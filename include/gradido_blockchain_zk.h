#ifndef GRADIDO_BLOCKCHAIN_ZK_H
#define GRADIDO_BLOCKCHAIN_ZK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*! Field elements cross the boundary as 32-byte little-endian (Pallas base field). */
#define GRDZK_VALUE_BYTES 32

/*! Shielded inputs / outputs per bundle. Fixed for now; padding is a privacy requirement,
 *  see privacy_todo.md §5. */
#define GRDZK_N_IN  2
#define GRDZK_N_OUT 2

#define GRDZK_OK                 0
#define GRDZK_ERR_NULL_POINTER  -1
#define GRDZK_ERR_BAD_ARITY     -2
#define GRDZK_ERR_BAD_VALUE     -3   /*!< not a canonical field element */
#define GRDZK_ERR_PROVE_FAILED  -4   /*!< witness does not satisfy the constraints */
#define GRDZK_ERR_VERIFY_FAILED -5   /*!< proof invalid for this sighash */
#define GRDZK_ERR_UNBALANCED    -6   /*!< sum(inputs) != sum(outputs) */
#define GRDZK_ERR_VALUE_RANGE   -7   /*!< a value is >= 2^160 */
#define GRDZK_ERR_PANIC        -99

/*! Owned byte buffer handed over from Rust. Release with grdzk_buffer_free. */
typedef struct grdzk_buffer {
    uint8_t* data;
    size_t   len;
} grdzk_buffer;

/*! Library version string, valid for the lifetime of the process. */
const char* grdzk_version(void);

/* ------------------------------------------------------------------ legacy skeleton
 *
 * grdzk_init, grdzk_prove and grdzk_verify belong to the first skeleton circuit (value
 * conservation over anchored values, the dropped decision E2). They prove nothing about notes,
 * keys or decay and must not be used to validate transfers; use grdzk_bundle_verify. Kept only
 * for the measurements in the README.
 */

/*! Build the keys of the skeleton circuit eagerly.
 *  \return GRDZK_OK or GRDZK_ERR_PANIC */
int32_t grdzk_init(void);

/*! Skeleton: prove that sum(inputs) == sum(outputs), bound to sighash.
 *  Each value must be in [0, 2^160).
 *
 *  \param inputs   n_in consecutive 32-byte little-endian values
 *  \param n_in     must equal GRDZK_N_IN
 *  \param outputs  n_out consecutive 32-byte little-endian values
 *  \param n_out    must equal GRDZK_N_OUT
 *  \param sighash  32 bytes little-endian, binds the proof to the transaction body
 *  \param out      receives the proof on success; caller must grdzk_buffer_free it
 *  \return GRDZK_OK or one of the GRDZK_ERR_* codes */
int32_t grdzk_prove(
    const uint8_t* inputs,
    size_t         n_in,
    const uint8_t* outputs,
    size_t         n_out,
    const uint8_t* sighash,
    grdzk_buffer*  out
);

/*! Verify a proof produced by grdzk_prove.
 *  \return GRDZK_OK, GRDZK_ERR_VERIFY_FAILED or another GRDZK_ERR_* code */
int32_t grdzk_verify(const uint8_t* proof, size_t proof_len, const uint8_t* sighash);

/*! Release a buffer returned by grdzk_prove. Safe on an already-empty buffer. */
void grdzk_buffer_free(grdzk_buffer* buf);

/* ====================================================================== shielded transfers
 *
 * What a node needs:
 *   grdzk_bundle_verify        proof and signatures of a shielded transfer
 *   grdzk_cross_verify         the same for a transfer between two communities
 *   grdzk_tree_*               note commitment tree; its roots are the valid anchors
 *   grdzk_creation_commitment  note commitment of a public creation (E7)
 *
 * Anchor history and nullifier set stay in the node, in LMDB. It takes anchor, nullifiers and
 * note commitments from the effects grdzk_bundle_verify returns, never from its own protobuf
 * parser, so what it checks and appends is exactly what the proof covered. Field elements are
 * 32 bytes little-endian and must be canonical.
 *
 * Pointers must not be NULL, even with a length of 0.
 */

#define GRDZK_ERR_WIRE          -10  /*!< ShieldedBundle/ShieldedAuthorization malformed */
#define GRDZK_ERR_PROOF         -11  /*!< proof does not verify */
#define GRDZK_ERR_SPEND_AUTH    -12  /*!< a spend authorisation signature is invalid */
#define GRDZK_ERR_BINDING       -13  /*!< binding signature invalid: values do not balance */
#define GRDZK_ERR_BAD_ADDRESS   -14  /*!< not a valid 43-byte raw address */
#define GRDZK_ERR_TREE_FULL     -15
#define GRDZK_ERR_BUFFER_TOO_SMALL -16 /*!< out_effects_size too small for this bundle */
#define GRDZK_ERR_DOUBLE_SPEND  -17  /*!< the bundle spends the same note twice */
#define GRDZK_ERR_CROSS_COMMUNITY -18 /*!< OUTBOUND and INBOUND do not belong together, or one of them
                                          was given to grdzk_bundle_verify */

/*! A bundle has 2 or 8 actions. A buffer of GRDZK_BUNDLE_MAX_EFFECTS_SIZE holds the effects of
 *  either. */
#define GRDZK_BUNDLE_MAX_ACTIONS      8
#define GRDZK_BUNDLE_MAX_EFFECTS_SIZE (48 + 64 * GRDZK_BUNDLE_MAX_ACTIONS)

/*! Build the keys of the shielded transfer circuit up front (about a second). */
int32_t grdzk_bundle_init(void);

/*! Verify proof and signatures of a shielded transfer inside one community. Thread-safe.
 *
 *  The encodings must be canonical (as the Rust encoder writes them); pass the bytes exactly as
 *  they appear in the transaction, do not re-encode them.
 *
 *  Checks that no note is spent twice within the bundle; whether a nullifier was spent by an
 *  earlier transaction is for the node to check. All notes of the bundle carry the coin of one
 *  community, which is part of the effects; it may differ from the community of the transfer.
 *
 *  \param shielded       serialised ShieldedBundle (inside the transaction body)
 *  \param authorization  serialised ShieldedAuthorization (next to the body)
 *  \param community      16 bytes, UUID of the transaction's community, as written
 *  \param now            TransactionBody.created_at in seconds
 *  \param sighash        32 bytes the signatures cover, grdzk_body_sighash(body_bytes)
 *  \param out_effects    written on success, 48 + 64 * n bytes for n actions:
 *                        anchor root (32) | coin community (16) | nullifier 0 | cm 0 | ... | nullifier n-1 | cm n-1
 *  \param out_effects_size  size of the out_effects buffer in bytes; never written beyond
 *  \param out_actions    receives n on success and with GRDZK_ERR_BUFFER_TOO_SMALL (then
 *                        nothing was verified and out_effects is untouched), otherwise 0
 *  \return GRDZK_OK or GRDZK_ERR_WIRE / _PROOF / _SPEND_AUTH / _BINDING / _DOUBLE_SPEND /
 *          _BUFFER_TOO_SMALL / another code */
int32_t grdzk_bundle_verify(
    const uint8_t* shielded,
    size_t         shielded_len,
    const uint8_t* authorization,
    size_t         authorization_len,
    const uint8_t* community,
    uint64_t       now,
    const uint8_t* sighash,
    uint8_t*       out_effects,
    size_t         out_effects_size,
    size_t*        out_actions
);

/* values of TransactionBody.CrossGroupType */
#define GRDZK_INBOUND   1
#define GRDZK_OUTBOUND  2

/*! Verify a transfer from community `from` to community `to`, both halves at once. Thread-safe.
 *
 *  The value leaves `from` with the OUTBOUND and arrives in `to` with the INBOUND. Proof that the
 *  hidden amount is not negative is the INBOUND itself, so an OUTBOUND is never valid alone:
 *
 *  - Nodes of `from` confirm an OUTBOUND only if its INBOUND came with it and this check passes,
 *    and keep the INBOUND with it. Then, as for every transfer: anchor known, nullifiers fresh,
 *    append the commitments (effects of GRDZK_OUTBOUND).
 *  - Nodes of `to` confirm an INBOUND only once its OUTBOUND is **confirmed on the chain of
 *    `from`** (the same body bytes) and this check passes. That can be days later: there is no
 *    time window against created_at. Do **not** look up its anchor, it is always the root of the
 *    empty tree, which is checked here. The nullifiers have to be fresh as always (effects of
 *    GRDZK_INBOUND); that also stops a second INBOUND for the same OUTBOUND.
 *
 *  Checked here: proofs and signatures of both halves, balance including the amount in transit,
 *  that the OUTBOUND names the hash of exactly this INBOUND body, and that amount commitment,
 *  created_at, origin of the coins and both communities agree.
 *
 *  \param outbound_body           body_bytes of the OUTBOUND transaction, not re-encoded
 *  \param outbound_authorization  its serialised ShieldedAuthorization
 *  \param inbound_body            body_bytes of the INBOUND transaction, not re-encoded
 *  \param inbound_authorization   its serialised ShieldedAuthorization
 *  \param from, to                16-byte UUIDs of the communities whose chains the OUTBOUND and the
 *                                 INBOUND are on
 *  \param half                    GRDZK_OUTBOUND or GRDZK_INBOUND: whose effects to return
 *  \param out_effects             written on success, same layout as grdzk_bundle_verify
 *  \param out_effects_size        at least GRDZK_BUNDLE_MAX_EFFECTS_SIZE
 *  \param out_actions             number of actions on success, otherwise 0
 *  \return GRDZK_OK, GRDZK_ERR_CROSS_COMMUNITY or a code of grdzk_bundle_verify */
int32_t grdzk_cross_verify(
    const uint8_t* outbound_body,
    size_t         outbound_body_len,
    const uint8_t* outbound_authorization,
    size_t         outbound_authorization_len,
    const uint8_t* inbound_body,
    size_t         inbound_body_len,
    const uint8_t* inbound_authorization,
    size_t         inbound_authorization_len,
    const uint8_t* from,
    const uint8_t* to,
    int32_t        half,
    uint8_t*       out_effects,
    size_t         out_effects_size,
    size_t*        out_actions
);

/*! The sighash of a transaction: BLAKE2b-256 (personalisation "Gradido_BodySigh") over
 *  GradidoTransaction.body_bytes, 32 bytes into out. This is the sighash for
 *  grdzk_bundle_verify, and what the owner's device signed after checking the body. */
int32_t grdzk_body_sighash(const uint8_t* body, size_t body_len, uint8_t* out);

/*! Opaque note commitment tree. Not thread-safe: one owner, or a lock around every call
 *  (grdzk_tree_root included). */
typedef struct GrdzkTree GrdzkTree;

/*! A new, empty tree; release with grdzk_tree_free. It lives in memory: rebuild it at startup
 *  by appending the stored commitments in their order. NULL on failure. */
GrdzkTree* grdzk_tree_new(void);
void grdzk_tree_free(GrdzkTree* tree);

/*! Append one 32-byte note commitment.
 *  \return GRDZK_OK, GRDZK_ERR_BAD_VALUE (not canonical) or GRDZK_ERR_TREE_FULL (2^32 notes) */
int32_t grdzk_tree_append(GrdzkTree* tree, const uint8_t* cm);

/*! Seal the tree after a confirmed transaction. */
int32_t grdzk_tree_checkpoint(GrdzkTree* tree);

/*! Current root, 32 bytes into out. */
int32_t grdzk_tree_root(const GrdzkTree* tree, uint8_t* out);

/*! Number of notes in the tree = position of the next note. */
int32_t grdzk_tree_size(const GrdzkTree* tree, uint64_t* out);

/*! Note commitment of a public creation. Its coins are those of the community itself.
 *  \param community     16 bytes, UUID of the community, as written
 *  \param value         GradidoUnit, below 2^63
 *  \param created_at    seconds, below 2^40
 *  \param expiry_epoch  below 2^16
 *  \param address       raw address, 43 bytes: diversifier (11) and compressed pk_d (32)
 *  \param position      leaf position the note gets (grdzk_tree_size before appending it);
 *                       the note's rho is derived from it, so identical creations stay distinct
 *  \param rseed         32 bytes, published with the creation
 *  \param memo_cm       32 bytes, commitment to the encrypted memo
 *  \param out_cm        receives the 32-byte note commitment
 *  \return GRDZK_OK, GRDZK_ERR_BAD_ADDRESS, or GRDZK_ERR_BAD_VALUE for a field out of range */
int32_t grdzk_creation_commitment(
    const uint8_t* community,
    uint64_t       value,
    uint64_t       created_at,
    uint64_t       expiry_epoch,
    const uint8_t* address,
    uint64_t       position,
    const uint8_t* rseed,
    const uint8_t* memo_cm,
    uint8_t*       out_cm
);

#ifdef __cplusplus
}
#endif

#endif /* GRADIDO_BLOCKCHAIN_ZK_H */
