/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __TRUSTED_TPM_H
#define __TRUSTED_TPM_H

#include <keys/trusted-type.h>

extern struct trusted_key_ops trusted_key_tpm_ops;

/**
 * struct trusted_key_tpm - TPM backend options and asymmetric key metadata
 * @keyhandle:		Parent storage key handle (%0x81 persistent MSO or
 *			%0x40 permanent hierarchy handle).
 * @keyauth:		Authorization value for @keyhandle.
 * @blobauth_len:	Byte length of @blobauth.
 * @blobauth:		Authorization value for the child key or sealed blob.
 * @pcrinfo_len:	Byte length of @pcrinfo (TPM 1.2).
 * @pcrinfo:		PCR binding structure (TPM 1.2).
 * @pcrlock:		PCR index to extend after unsealing (TPM 1.2).
 * @hash:		Hash algorithm ID used for policy digests.
 * @policydigest_len:	Byte length of @policydigest.
 * @policydigest:	Expected authorization policy digest.
 * @policyhandle:	Handle of an externally established TPM 2.0 policy
 *			session.
 * @attrs:		Parsed ``TPMA_OBJECT`` flags of an asymmetric key.
 * @alg_type:		Asymmetric algorithm (%TPM_ALG_RSA or %TPM_ALG_ECC),
 *			or %0 for sealed symmetric keys.
 * @scheme:		Key scheme from ``TPMT_PUBLIC`` (for example
 *			%TPM_ALG_NULL, %TPM_ALG_RSASSA, %TPM_ALG_RSAES,
 *			%TPM_ALG_OAEP, or %TPM_ALG_ECDSA).
 * @scheme_hash:	Fixed TPM hash algorithm for @scheme, or %TPM_ALG_NULL
 *			when the caller may select the digest per operation.
 * @key_bits:		Modulus or curve size in bits.
 * @coord_size:		ECC coordinate byte size (%32, %48, or %66), or %0 for
 *			RSA keys.
 */
struct trusted_key_tpm {
	u32 keyhandle;
	unsigned char keyauth[TPM_DIGEST_SIZE];
	u32 blobauth_len;
	unsigned char blobauth[TPM_DIGEST_SIZE];
	u32 pcrinfo_len;
	unsigned char pcrinfo[MAX_PCRINFO_SIZE];
	int pcrlock;
	u32 hash;
	u32 policydigest_len;
	unsigned char policydigest[MAX_DIGEST_SIZE];
	u32 policyhandle;
	u32 attrs;
	u16 alg_type;
	u16 scheme;
	u16 scheme_hash;
	u16 key_bits;
	u16 coord_size;
};

int tpm2_seal_trusted(struct tpm_chip *chip,
		      struct trusted_key_payload *payload,
		      struct trusted_key_options *options);
int tpm2_unseal_trusted(struct tpm_chip *chip,
			struct trusted_key_payload *payload,
			struct trusted_key_options *options);
int tpm2_asym_query(const struct trusted_key_payload *payload,
		    const struct kernel_pkey_params *params,
		    struct kernel_pkey_query *info);
int tpm2_asym_eds_op(struct tpm_chip *chip,
		     const struct trusted_key_payload *payload,
		     struct kernel_pkey_params *params,
		     const void *in, void *out);
int tpm2_asym_verify_signature(struct tpm_chip *chip,
			       const struct trusted_key_payload *payload,
			       struct kernel_pkey_params *params,
			       const void *in, const void *in2);
#endif
