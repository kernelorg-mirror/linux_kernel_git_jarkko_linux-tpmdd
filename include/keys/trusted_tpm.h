/* SPDX-License-Identifier: GPL-2.0 */

#ifndef __TRUSTED_TPM_H
#define __TRUSTED_TPM_H

#include <keys/trusted-type.h>

#define MAX_PCRINFO_SIZE	64

/* Allow for eight SHA-512 PolicyOR branches and their digest list. */
#define TPM_MAX_BLOB_SIZE	2048

extern struct trusted_key_ops trusted_key_tpm_ops;

struct trusted_key_tpm {
	u32 keyhandle;
	u32 policyhandle;
	u32 pcrlock;
	enum hash_algo hash;
	u16 keytype;
	u16 blobauth_len;
	u16 pcrinfo_len;
	u16 policydigest_len;
	u8 keyauth[TPM_DIGEST_SIZE];
	u8 blobauth[TPM2_MAX_DIGEST_SIZE];
	u8 pcrinfo[MAX_PCRINFO_SIZE];
	u8 policydigest[TPM2_MAX_DIGEST_SIZE];
};

int tpm2_seal_trusted(struct tpm_chip *chip,
		      struct trusted_key_payload *payload,
		      const struct trusted_key_tpm *private);
int tpm2_unseal_trusted(struct tpm_chip *chip,
			struct trusted_key_payload *payload,
			struct trusted_key_tpm *private);

#endif
