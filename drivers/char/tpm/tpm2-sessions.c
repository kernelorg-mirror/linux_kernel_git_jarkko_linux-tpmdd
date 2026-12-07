// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2018 James.Bottomley@HansenPartnership.com
 * Copyright (C) 2026 Opinsys Oy
 *
 * Cryptographic helper routines for TCG TPM 2.0 integrity sessions.
 */

#include "tpm.h"
#include <linux/random.h>
#include <linux/scatterlist.h>
#include <linux/tcg_hash.h>
#include <linux/unaligned.h>
#include <crypto/kpp.h>
#include <crypto/ecdh.h>
#include <crypto/hash_info.h>
#include <crypto/utils.h>

/* maximum number of names the TPM must remember for authorization */
#define AUTH_MAX_NAMES	3

#define AES_KEY_BYTES	AES_KEYSIZE_128
#define AES_KEY_BITS	(AES_KEY_BYTES*8)

/* Cached session state and the authorization for the current command. */
struct tpm2_auth {
	u32 handle;
	u32 response_session; /* One-based, zero before HMAC calculation. */
	u16 hash_alg;
	u16 digest_size;
	u8 our_nonce[TPM2_MAX_DIGEST_SIZE];
	u8 tpm_nonce[TPM2_MAX_DIGEST_SIZE];
	/* sessionValue = sessionKey (empty if unsalted) || authValue */
	u8 session_value[2 * TPM2_MAX_DIGEST_SIZE];
	u16 session_key_len;
	u16 session_value_len;
	u8 attrs;
	bool has_rhandle;
	u8 nr_names;
	__be32 ordinal;

	/* Session setup consumes the salt before the first command adds Names. */
	union {
		u8 salt[TPM2_MAX_DIGEST_SIZE];
		struct {
			u16 size;
			u8 data[TPM2_MAX_NAME_SIZE];
		} names[AUTH_MAX_NAMES];
	};
};

static unsigned int tpm2_session_offset(unsigned int handles)
{
	return TPM_HEADER_SIZE + handles * sizeof(u32);
}

/**
 * tpm_buf_append_name() - Append a handle and store TPM name
 * @chip:	TPM chip to use.
 * @handle:	TPM handle to be appended.
 * @name:	TPM name of the handle.
 * @name_size:	Size of the TPM name.
 *
 * In order to compute session HMACs, we need to know the names of the
 * objects pointed to by the handles. For permanent and PCR handles this is
 * the 4-byte big-endian handle; for volatile objects, persistent objects
 * and NV areas this is the name resolved with tpm2_read_public().
 *
 * An invalid name or authorization area ends the session.
 *
 * Return: 0 on success or ``-EIO`` on failure.
 */
int tpm_buf_append_name(struct tpm_chip *chip, u32 handle,
			const void *name, u16 name_size)
{
	struct tpm_buf *buf = tpm_chip_buf(chip);
	struct tpm2_auth *auth = chip->auth;
	unsigned int slot;

	if (!auth) {
		tpm_buf_append_u32(buf, handle);
		return 0;
	}

	slot = auth->nr_names;
	if (slot >= AUTH_MAX_NAMES) {
		dev_err(&chip->dev, "too many handles\n");
		goto err;
	}
	if (tpm2_session_offset(slot) != tpm_buf_length(buf)) {
		dev_err(&chip->dev, "session state malformed\n");
		goto err;
	}
	if (name_size > sizeof(auth->names[slot].data)) {
		dev_err(&chip->dev, "name too long: %u\n", name_size);
		goto err;
	}
	tpm_buf_append_u32(buf, handle);
	memcpy(auth->names[slot].data, name, name_size);
	auth->names[slot].size = name_size;
	auth->nr_names++;
	return 0;

err:
	tpm2_end_auth_session(chip);
	return -EIO;
}
EXPORT_SYMBOL_GPL(tpm_buf_append_name);

static void tpm_buf_append_auth(struct tpm_chip *chip, const u8 *passphrase,
				unsigned int passphrase_len)
{
	struct tpm_buf *buf = tpm_chip_buf(chip);
	const struct tpm_header *head = (const void *)buf->data;
	u32 cc = be32_to_cpu(head->ordinal);
	u32 len = 9 + passphrase_len;
	unsigned int offset;
	int i;

	i = tpm2_find_cc(chip, cc);
	if (i < 0) {
		dev_err(&chip->dev, "command 0x%08x not found\n", cc);
		buf->flags |= TPM_BUF_INVALID;
		return;
	}

	offset = tpm2_session_offset(tpm2_cmd_handles(chip->cc_attrs_tbl[i]));

	if (tpm_buf_length(buf) != offset) {
		u32 size;

		/* The TPM supplies the handle count, not the caller. */
		if (offset + sizeof(size) > buf->length) {
			buf->flags |= TPM_BUF_INVALID;
			return;
		}

		size = get_unaligned_be32(&buf->data[offset]);
		if (size < 9 || size != buf->length - offset - sizeof(size)) {
			buf->flags |= TPM_BUF_INVALID;
			return;
		}
		put_unaligned_be32(size + len, &buf->data[offset]);
	} else {
		tpm_buf_append_u32(buf, len);
	}
	/* auth handle */
	tpm_buf_append_u32(buf, TPM2_RS_PW);
	/* nonce */
	tpm_buf_append_u16(buf, 0);
	/* attributes */
	tpm_buf_append_u8(buf, 0);
	/* passphrase */
	tpm_buf_append_u16(buf, passphrase_len);
	tpm_buf_append(buf, passphrase, passphrase_len);
}

/**
 * tpm_buf_append_hmac_session() - Append a TPM session element
 * @chip: the TPM chip structure
 * @attributes: The session attributes
 * @passphrase: The session authority (NULL if none)
 * @passphrase_len: The length of the session authority (0 if none)
 *
 * Reserve space for the HMAC. tpm_transmit_cmd() computes it after all
 * command parameters have been appended and verifies the response HMAC.
 * TPM2_SA_DECRYPT encrypts the first command parameter and TPM2_SA_ENCRYPT
 * decrypts the first response parameter.
 */
void tpm_buf_append_hmac_session(struct tpm_chip *chip, u8 attributes,
				 const u8 *passphrase, unsigned int passphrase_len)
{
	struct tpm_buf *buf = tpm_chip_buf(chip);
	unsigned int offset;
	struct tpm2_auth *auth = chip->auth;
	u32 len;

	if (WARN_ON_ONCE(passphrase_len > TPM2_MAX_DIGEST_SIZE ||
			 (passphrase_len && !passphrase))) {
		buf->flags |= TPM_BUF_INVALID;
		return;
	}

	if (!tpm2_integrity_enabled(chip) && !auth) {
		tpm_buf_append_auth(chip, passphrase, passphrase_len);
		return;
	}

	buf->flags |= TPM_BUF_HMAC;
	if (!auth)
		return;

	/* The TPM excludes trailing zeros from the HMAC key. */
	while (passphrase_len && !passphrase[passphrase_len - 1])
		passphrase_len--;

	auth->attrs = attributes | TPM2_SA_CONTINUE_SESSION;
	auth->session_value_len = auth->session_key_len + passphrase_len;
	if (passphrase_len)
		memcpy(auth->session_value + auth->session_key_len, passphrase, passphrase_len);

	offset = tpm2_session_offset(auth->nr_names);
	if (offset != tpm_buf_length(buf)) {
		/* we're not the first session */
		len = get_unaligned_be32(&buf->data[offset]);
		if (sizeof(len) + len + offset != tpm_buf_length(buf)) {
			WARN(1, "session length mismatch, cannot append");
			buf->flags |= TPM_BUF_INVALID;
			return;
		}

		/* add our new session */
		len += 9 + 2 * auth->digest_size;
		put_unaligned_be32(len, &buf->data[offset]);
	} else {
		tpm_buf_append_u32(buf, 9 + 2 * auth->digest_size);
	}

	get_random_bytes(auth->our_nonce, auth->digest_size);
	tpm_buf_append_u32(buf, auth->handle);
	tpm_buf_append_u16(buf, auth->digest_size);
	tpm_buf_append(buf, auth->our_nonce, auth->digest_size);
	tpm_buf_append_u8(buf, auth->attrs);
	/* Reserve space for the HMAC. */
	tpm_buf_append_u16(buf, auth->digest_size);
	tpm_buf_reserve(buf, auth->digest_size);
}
EXPORT_SYMBOL_GPL(tpm_buf_append_hmac_session);

#ifdef CONFIG_TCG_TPM2_HMAC
static char *integrity_hierarchy = "off";
module_param(integrity_hierarchy, charp, 0444);
MODULE_PARM_DESC(integrity_hierarchy,
		 "TPM2 salting hierarchy: off (default), null, owner, endorsement or platform");

static char *integrity_hash = "sha256";
module_param(integrity_hash, charp, 0444);
MODULE_PARM_DESC(integrity_hash,
		 "TPM2 primary and session hash: sha1, sha256 (default), sha384 or sha512");

/* Both contexts are session nonces. The requested length is in bytes. */
static void tpm2_kdfa(const struct tpm2_auth *auth, const u8 *key, u32 key_len,
		      const char *label, const u8 *u, const u8 *v,
		      u32 bytes, u8 *out)
{
	const __be32 bits = cpu_to_be32(bytes * 8);
	const size_t label_len = strlen(label) + 1;
	u8 block[TPM2_MAX_DIGEST_SIZE];
	u32 counter = 1, offset = 0;
	u16 alg = auth->hash_alg;

	while (offset < bytes) {
		u32 len = min_t(u32, bytes - offset, auth->digest_size);
		__be32 c = cpu_to_be32(counter++);
		union tcg_hmac_ctx hctx;

		tcg_hmac_init(alg, &hctx, key, key_len);
		tcg_hmac_update(alg, &hctx, &c, sizeof(c));
		tcg_hmac_update(alg, &hctx, label, label_len);
		tcg_hmac_update(alg, &hctx, u, auth->digest_size);
		tcg_hmac_update(alg, &hctx, v, auth->digest_size);
		tcg_hmac_update(alg, &hctx, &bits, sizeof(bits));
		tcg_hmac_final(alg, &hctx, block);
		memcpy(out + offset, block, len);
		offset += len;
	}
	memzero_explicit(block, sizeof(block));
}

static void tpm2_crypt_parameter(const struct tpm2_auth *auth, u8 *data, u16 len,
				 bool encrypt)
{
	const u8 *newer = encrypt ? auth->our_nonce : auth->tpm_nonce;
	const u8 *older = encrypt ? auth->tpm_nonce : auth->our_nonce;
	u8 key_iv[AES_KEY_BYTES + AES_BLOCK_SIZE];
	struct aes_enckey key;

	tpm2_kdfa(auth, auth->session_value, auth->session_value_len, "CFB",
		  newer, older, sizeof(key_iv), key_iv);
	aes_prepareenckey(&key, key_iv, AES_KEY_BYTES);
	if (encrypt)
		aescfb_encrypt(&key, data, data, len, key_iv + AES_KEY_BYTES);
	else
		aescfb_decrypt(&key, data, data, len, key_iv + AES_KEY_BYTES);
	aes_zeroize_enckey(&key);
	memzero_explicit(key_iv, sizeof(key_iv));
}

/* KDFe produces one digest using the salting key's Name algorithm. */
static void tpm2_kdfe(const struct tpm2_salt_key *key, const u8 *x, u8 *salt)
{
	const __be32 counter = cpu_to_be32(1);
	u16 alg = key->hash_alg;
	union tcg_hash_ctx ctx;

	tcg_hash_init(alg, &ctx);
	tcg_hash_update(alg, &ctx, &counter, sizeof(counter));
	tcg_hash_update(alg, &ctx, salt, EC_PT_SZ);
	tcg_hash_update(alg, &ctx, "SECRET", sizeof("SECRET"));
	tcg_hash_update(alg, &ctx, x, EC_PT_SZ);
	tcg_hash_update(alg, &ctx, key->x, EC_PT_SZ);
	tcg_hash_final(alg, &ctx, salt);
}

static int tpm_buf_append_salt(struct tpm_chip *chip, struct tpm2_auth *auth)
{
	struct tpm_buf *buf = tpm_chip_buf(chip);
	struct crypto_kpp *kpp;
	struct kpp_request *req;
	DECLARE_CRYPTO_WAIT(wait);
	struct scatterlist s[2], d[1];
	struct ecdh p = {};
	u8 encoded_key[EC_PT_SZ], *x, *y;
	unsigned int buf_len;
	int rc;

	/* Generate the ephemeral public point directly in the command. */
	tpm_buf_append_u16(buf, 2 * (sizeof(u16) + EC_PT_SZ));
	tpm_buf_append_u16(buf, EC_PT_SZ);
	x = tpm_buf_reserve(buf, EC_PT_SZ);
	tpm_buf_append_u16(buf, EC_PT_SZ);
	y = tpm_buf_reserve(buf, EC_PT_SZ);
	if (!x || !y)
		return -E2BIG;
	sg_init_table(s, 2);
	sg_set_buf(&s[0], x, EC_PT_SZ);
	sg_set_buf(&s[1], y, EC_PT_SZ);

	kpp = crypto_alloc_kpp("ecdh-nist-p256", CRYPTO_ALG_INTERNAL, 0);
	if (IS_ERR(kpp)) {
		dev_err(&chip->dev, "crypto ecdh allocation failed\n");
		return PTR_ERR(kpp);
	}

	buf_len = crypto_ecdh_key_len(&p);
	if (sizeof(encoded_key) < buf_len) {
		dev_err(&chip->dev, "ECDH key needs %u bytes\n", buf_len);
		rc = -EINVAL;
		goto out_free_kpp;
	}
	rc = crypto_ecdh_encode_key(encoded_key, buf_len, &p);
	if (rc)
		goto out_free_kpp;

	/* An empty private key requests a random one. */
	rc = crypto_kpp_set_secret(kpp, encoded_key, buf_len);
	if (rc)
		goto out_free_kpp;

	req = kpp_request_alloc(kpp, GFP_KERNEL);
	if (!req) {
		rc = -ENOMEM;
		goto out_free_kpp;
	}
	kpp_request_set_callback(req, CRYPTO_TFM_REQ_MAY_BACKLOG,
				 crypto_req_done, &wait);
	kpp_request_set_input(req, NULL, 0);
	kpp_request_set_output(req, s, 2 * EC_PT_SZ);
	rc = crypto_wait_req(crypto_kpp_generate_public_key(req), &wait);
	if (rc)
		goto out_free_req;

	/* KDFe uses only the x coordinate of the shared point. */
	sg_set_buf(&s[0], chip->salt_key->x, EC_PT_SZ);
	sg_set_buf(&s[1], chip->salt_key->y, EC_PT_SZ);
	kpp_request_set_input(req, s, 2 * EC_PT_SZ);
	sg_init_one(d, auth->salt, EC_PT_SZ);
	kpp_request_set_output(req, d, EC_PT_SZ);
	rc = crypto_wait_req(crypto_kpp_compute_shared_secret(req), &wait);
	if (!rc)
		tpm2_kdfe(chip->salt_key, x, auth->salt);

out_free_req:
	kpp_request_free(req);
out_free_kpp:
	crypto_free_kpp(kpp);
	return rc;
}
#endif /* CONFIG_TCG_TPM2_HMAC */

static void tpm2_auth_hmac(const struct tpm2_auth *auth, const u8 *hash,
			   const u8 *newer, const u8 *older, u8 *out)
{
	u16 alg = auth->hash_alg;
	union tcg_hmac_ctx hctx;

	tcg_hmac_init(alg, &hctx, auth->session_value, auth->session_value_len);
	tcg_hmac_update(alg, &hctx, hash, auth->digest_size);
	tcg_hmac_update(alg, &hctx, newer, auth->digest_size);
	tcg_hmac_update(alg, &hctx, older, auth->digest_size);
	tcg_hmac_update(alg, &hctx, &auth->attrs, 1);
	tcg_hmac_final(alg, &hctx, out);
}

/**
 * tpm2_integrity_fill() - Fill in the command HMAC
 * @chip: the TPM chip structure
 *
 * Encrypt the first parameter, if requested, before hashing the command.
 *
 * Return: 0 on success or -EIO after ending a malformed session.
 */
int tpm2_integrity_fill(struct tpm_chip *chip)
{
	struct tpm_buf *buf = tpm_chip_buf(chip);
	struct tpm_header *head = (struct tpm_header *)buf->data;
	off_t offset_s, offset_p;
	struct tpm2_auth *auth = chip->auth;
	u8 cphash[TPM2_MAX_DIGEST_SIZE];
	union tcg_hash_ctx sctx;
	u32 cc, handles, auth_size;
	u8 *hmac = NULL;
	u32 attrs;
	int i;

	if (!auth)
		return -EIO;

	/* save the command code in BE format */
	auth->ordinal = head->ordinal;

	cc = be32_to_cpu(head->ordinal);

	i = tpm2_find_cc(chip, cc);
	if (i < 0) {
		dev_err(&chip->dev, "command 0x%08x not found\n", cc);
		goto err;
	}

	attrs = chip->cc_attrs_tbl[i];
	auth->has_rhandle = attrs & BIT(TPM2_CC_ATTR_RHANDLE);

	handles = tpm2_cmd_handles(attrs);
	if (handles > AUTH_MAX_NAMES || handles != auth->nr_names)
		goto err;
	offset_s = tpm2_session_offset(handles);
	if (offset_s + sizeof(auth_size) > buf->length)
		goto err;
	auth_size = tpm_buf_read_u32(buf, &offset_s);
	if (auth_size > buf->length - offset_s)
		goto err;

	offset_p = offset_s + auth_size;
	for (i = 1; offset_s < offset_p; i++) {
		u32 handle;
		u16 len;
		u8 session_attrs;

		if (offset_s + sizeof(handle) + sizeof(len) > offset_p)
			goto err;
		handle = tpm_buf_read_u32(buf, &offset_s);
		len = tpm_buf_read_u16(buf, &offset_s);
		offset_s += len; /* nonce */
		if (offset_s + sizeof(session_attrs) + sizeof(len) > offset_p)
			goto err;
		session_attrs = tpm_buf_read_u8(buf, &offset_s);
		len = tpm_buf_read_u16(buf, &offset_s);
		if (offset_s + len > offset_p)
			goto err;
		if (handle == auth->handle && auth->attrs == session_attrs) {
			if (len != auth->digest_size || hmac)
				goto err;
			hmac = &buf->data[offset_s];
			auth->response_session = i;
		}
		offset_s += len;
	}
	if (!hmac) {
		dev_err(&chip->dev, "could not find HMAC session\n");
		goto err;
	}

	/* encrypt before HMAC */
#ifdef CONFIG_TCG_TPM2_HMAC
	if (auth->attrs & TPM2_SA_DECRYPT) {
		u16 len;

		if (offset_p + sizeof(len) > buf->length)
			goto err;
		len = tpm_buf_read_u16(buf, &offset_p);
		if (offset_p + len > buf->length)
			goto err;
		tpm2_crypt_parameter(auth, &buf->data[offset_p], len, true);
	}
#endif

	tcg_hash_init(auth->hash_alg, &sctx);
	tcg_hash_update(auth->hash_alg, &sctx, &head->ordinal, sizeof(head->ordinal));
	for (i = 0; i < handles; i++)
		tcg_hash_update(auth->hash_alg, &sctx, auth->names[i].data,
				auth->names[i].size);
	if (offset_s != tpm_buf_length(buf))
		tcg_hash_update(auth->hash_alg, &sctx, &buf->data[offset_s],
				tpm_buf_length(buf) - offset_s);
	tcg_hash_final(auth->hash_alg, &sctx, cphash);
	tpm2_auth_hmac(auth, cphash, auth->our_nonce, auth->tpm_nonce, hmac);
	return 0;

err:
	tpm2_end_auth_session(chip);
	return -EIO;
}

/**
 * tpm2_integrity_check() - Verify the response HMAC
 * @chip: the TPM chip structure
 * @rc: transport or TPM status
 *
 * Return: The original error, or the result of verifying the response.
 */
int tpm2_integrity_check(struct tpm_chip *chip, int rc)
{
	struct tpm_buf *buf = tpm_chip_buf(chip);
	struct tpm_header *head = (struct tpm_header *)buf->data;
	struct tpm2_auth *auth = chip->auth;
	u16 tag = be16_to_cpu(head->tag);
	u8 rphash[TPM2_MAX_DIGEST_SIZE];
	off_t offset_s, offset_p;
	union tcg_hash_ctx sctx;
	u32 parm_len;
	u16 len;
	int i;

	if (rc)
		goto out_session;

	rc = -EINVAL;
	if (WARN_ON_ONCE(!auth->response_session))
		goto out;
	if (tag != TPM2_ST_SESSIONS) {
		dev_err(&chip->dev, "TPM: HMAC response check has no sessions tag\n");
		goto out;
	}

	offset_s = TPM_HEADER_SIZE + (auth->has_rhandle ? sizeof(u32) : 0);
	if (offset_s + sizeof(parm_len) > buf->length)
		goto out;
	parm_len = tpm_buf_read_u32(buf, &offset_s);
	if (parm_len > buf->length - offset_s)
		goto out;
	offset_p = offset_s;
	offset_s += parm_len;
	/* skip over any sessions before ours */
	for (i = 1; i < auth->response_session; i++) {
		if (offset_s + sizeof(len) > buf->length)
			goto out;
		len = tpm_buf_read_u16(buf, &offset_s);
		offset_s += len + sizeof(auth->attrs);
		if (offset_s + sizeof(len) > buf->length)
			goto out;
		len = tpm_buf_read_u16(buf, &offset_s);
		offset_s += len;
	}
	/* TPM nonce */
	if (offset_s + sizeof(len) > buf->length)
		goto out;
	len = tpm_buf_read_u16(buf, &offset_s);
	if (len != auth->digest_size ||
	    offset_s + len + sizeof(auth->attrs) + sizeof(len) > buf->length)
		goto out;
	memcpy(auth->tpm_nonce, &buf->data[offset_s], len);
	offset_s += len;
	tpm_buf_read_u8(buf, &offset_s); /* session attributes */
	len = tpm_buf_read_u16(buf, &offset_s);
	if (offset_s + len != tpm_buf_length(buf))
		goto out;
	if (len != auth->digest_size)
		goto out;
	/*
	 * offset_s points to the HMAC. now calculate comparison, beginning
	 * with rphash
	 */
	tcg_hash_init(auth->hash_alg, &sctx);
	tcg_hash_update(auth->hash_alg, &sctx, &head->return_code, sizeof(head->return_code));
	tcg_hash_update(auth->hash_alg, &sctx, &auth->ordinal, sizeof(auth->ordinal));
	tcg_hash_update(auth->hash_alg, &sctx, &buf->data[offset_p], parm_len);
	tcg_hash_final(auth->hash_alg, &sctx, rphash);
	tpm2_auth_hmac(auth, rphash, auth->tpm_nonce, auth->our_nonce, rphash);
	if (crypto_memneq(rphash, &buf->data[offset_s], auth->digest_size)) {
		dev_err(&chip->dev, "TPM: HMAC check failed\n");
		goto out;
	}

	/* now do response decryption */
#ifdef CONFIG_TCG_TPM2_HMAC
	if (auth->attrs & TPM2_SA_ENCRYPT) {
		if (parm_len < sizeof(len))
			goto out;
		len = tpm_buf_read_u16(buf, &offset_p);
		if (len > parm_len - sizeof(len))
			goto out;
		tpm2_crypt_parameter(auth, &buf->data[offset_p], len, false);
	}
#endif
	rc = 0;

out:
	if (rc && auth->ordinal == cpu_to_be32(TPM2_CC_CREATE_PRIMARY)) {
		if (buf->length >= TPM_HEADER_SIZE + sizeof(u32)) {
			u32 handle = get_unaligned_be32(&buf->data[TPM_HEADER_SIZE]);

			if (tpm2_handle_mso(handle) == TPM2_MSO_VOLATILE)
				tpm2_flush_context(chip, handle);
		}
		tpm2_end_auth_session(chip);
		return rc;
	}
out_session:
	/* Keep the session key, not the command's authorization value. */
	memzero_explicit(auth->session_value + auth->session_key_len,
			 auth->session_value_len - auth->session_key_len);
	auth->session_value_len = auth->session_key_len;
	auth->response_session = 0;
	auth->nr_names = 0;
	return rc;
}

/**
 * tpm2_end_auth_session() - kill the allocated auth session
 * @chip: the TPM chip structure
 *
 * Flush the session started by tpm2_start_auth_session() and free its
 * resources. Do nothing if there is no active session.
 */
void tpm2_end_auth_session(struct tpm_chip *chip)
{
	struct tpm2_auth *auth = chip->auth;

	if (!auth)
		return;

	tpm2_flush_context(chip, auth->handle);
	kfree_sensitive(auth);
	chip->auth = NULL;
}
EXPORT_SYMBOL(tpm2_end_auth_session);

static int tpm2_parse_start_auth_session(struct tpm_chip *chip,
					 struct tpm2_auth *auth,
					 enum tpm2_session_types type,
					 u16 size, u32 *handle)
{
	struct tpm_buf *buf = tpm_chip_buf(chip);
	off_t offset = TPM_HEADER_SIZE;
	u32 session;

	if (offset + sizeof(session) > buf->length)
		return -EIO;
	session = tpm_buf_read_u32(buf, &offset);
	if (tpm2_handle_mso(session) !=
	    (type == TPM2_SE_POLICY ? TPM2_MSO_POLICY : TPM2_MSO_SESSION))
		return -EIO;

	if (offset + sizeof(u16) + size != buf->length ||
	    tpm_buf_read_u16(buf, &offset) != size) {
		tpm2_flush_context(chip, session);
		return -EIO;
	}

	if (handle)
		*handle = session;
	if (!auth)
		return 0;

	auth->handle = session;
	memcpy(auth->tpm_nonce, &buf->data[offset], size);
#ifdef CONFIG_TCG_TPM2_HMAC
	/* The salt and the policy session can use different hashes. */
	if (tpm2_integrity_enabled(chip)) {
		tpm2_kdfa(auth, auth->salt, tcg_hash_digestsize(chip->salt_key->hash_alg),
			  "ATH", auth->tpm_nonce, auth->our_nonce, auth->digest_size,
			  auth->session_value);
		memzero_explicit(auth->salt, sizeof(auth->salt));
		auth->session_key_len = auth->digest_size;
	}
#endif

	return 0;
}

#ifdef CONFIG_TCG_TPM2_HMAC
static int tpm2_load_salt_key(struct tpm_chip *chip, u32 *handle)
{
	struct tpm2_salt_key *key = chip->salt_key;
	unsigned int offset = 0;
	int rc;

	rc = tpm2_load_context(chip, key->context, &offset, handle);
	/* Recreate a lost context only if the original Name still matches. */
	if (rc == -EINVAL)
		rc = tpm2_create_salt_key(chip, key, handle);
	if (!rc)
		return 0;

	chip->flags |= TPM_CHIP_FLAG_DISABLE;
	return -ENODEV;
}
#endif /* CONFIG_TCG_TPM2_HMAC */

static int tpm2_start_session(struct tpm_chip *chip, enum tpm2_session_types type,
			      bool track, u16 hash_alg, u32 *handle)
{
	bool salted = track && tpm2_integrity_enabled(chip);
	unsigned int size = tcg_hash_digestsize(hash_alg);
	struct tpm_buf *buf = tpm_chip_buf(chip);
	u32 salt_handle = TPM2_RH_NULL;
	u8 *nonce;
	int rc;

	if (!size)
		return -EOPNOTSUPP;

	struct tpm2_auth *auth __free(kfree_sensitive) = track ? kzalloc_obj(*auth) : NULL;

	if (track) {
		if (!auth)
			return -ENOMEM;

		auth->hash_alg = hash_alg;
		auth->digest_size = size;
	}

#ifdef CONFIG_TCG_TPM2_HMAC
	if (salted) {
		rc = tpm2_load_salt_key(chip, &salt_handle);
		if (rc)
			return rc;
	}
#endif

	tpm_buf_init(buf, TPM2_ST_NO_SESSIONS, TPM2_CC_START_AUTH_SESS);
	tpm_buf_append_u32(buf, salt_handle);
	tpm_buf_append_u32(buf, TPM2_RH_NULL);
	tpm_buf_append_u16(buf, size);
	nonce = tpm_buf_reserve(buf, size);
	if (nonce) {
		get_random_bytes(nonce, size);
		if (auth)
			memcpy(auth->our_nonce, nonce, size);
	}

#ifdef CONFIG_TCG_TPM2_HMAC
	if (salted) {
		rc = tpm_buf_append_salt(chip, auth);
		if (rc) {
			tpm2_flush_context(chip, salt_handle);
			return rc;
		}
	}
#endif
	if (!salted)
		tpm_buf_append_u16(buf, 0);

	tpm_buf_append_u8(buf, type);
	if (salted) {
		tpm_buf_append_u16(buf, TCG_ALG_AES);
		tpm_buf_append_u16(buf, AES_KEY_BITS);
		tpm_buf_append_u16(buf, TCG_ALG_CFB);
	} else {
		tpm_buf_append_u16(buf, TCG_ALG_NULL);
	}
	tpm_buf_append_u16(buf, hash_alg);

	rc = tpm_ret_to_err(tpm_transmit_cmd(chip, 0, "TPM2_StartAuthSession"));
	if (!rc)
		rc = tpm2_parse_start_auth_session(chip, auth, type, size, handle);
	if (salted)
		tpm2_flush_context(chip, salt_handle);
	if (!rc && auth)
		chip->auth = no_free_ptr(auth);
	return rc;
}

/**
 * tpm2_start_auth_session() - Start or reuse a salted HMAC session
 * @chip: TPM chip
 *
 * Return: 0 on success or if bus protection is disabled, otherwise a
 *         negative error code.
 */
int tpm2_start_auth_session(struct tpm_chip *chip)
{
	if (!tpm2_integrity_enabled(chip) || chip->auth)
		return 0;

	return tpm2_start_session(chip, TPM2_SE_HMAC, true, chip->salt_key->hash_alg, NULL);
}
EXPORT_SYMBOL(tpm2_start_auth_session);

/**
 * tpm2_start_policy_session() - Start a policy session
 * @chip: TPM chip
 * @auth_value: Track the session for PolicyAuthValue HMAC authorization
 * @hash_alg: Name algorithm of the object to authorize
 * @handle: Returned policy session handle
 *
 * A tracked session replaces the chip's cached authorization session. It is
 * salted when bus protection is enabled. The caller must end it with
 * tpm2_end_auth_session() before calling tpm_put_ops(). An untracked session
 * remains unsalted and must be flushed with tpm2_flush_context().
 *
 * Context: Sleepable context with chip operations held via tpm_try_get_ops().
 *
 * Return: 0 on success or a negative error code.
 */
int tpm2_start_policy_session(struct tpm_chip *chip, bool auth_value, u16 hash_alg, u32 *handle)
{
	if (auth_value)
		tpm2_end_auth_session(chip);

	return tpm2_start_session(chip, TPM2_SE_POLICY, auth_value, hash_alg, handle);
}
EXPORT_SYMBOL_GPL(tpm2_start_policy_session);

#ifdef CONFIG_TCG_TPM2_HMAC
/**
 * tpm2_integrity_init() - Create and save the salting primary when requested
 * @chip: TPM chip
 *
 * Return: 0 on success, a positive TPM response code or a negative error code.
 */
int tpm2_integrity_init(struct tpm_chip *chip)
{
	u32 hierarchy, handle;
	int crypto_id, hash_alg, rc;

	crypto_id = match_string(hash_algo_name, HASH_ALGO__LAST, integrity_hash);
	hash_alg = crypto_id < 0 ? crypto_id : tpm2_find_hash_alg(crypto_id);
	if (hash_alg < 0 || !tcg_hash_digestsize(hash_alg)) {
		dev_err(&chip->dev, "invalid integrity_hash: %s\n", integrity_hash);
		return -EINVAL;
	}

	if (!strcmp(integrity_hierarchy, "off"))
		return 0;

	if (!strcmp(integrity_hierarchy, "null")) {
		hierarchy = TPM2_RH_NULL;
	} else if (!strcmp(integrity_hierarchy, "owner")) {
		hierarchy = TPM2_RH_OWNER;
	} else if (!strcmp(integrity_hierarchy, "endorsement")) {
		hierarchy = TPM2_RH_ENDORSEMENT;
	} else if (!strcmp(integrity_hierarchy, "platform")) {
		hierarchy = TPM2_RH_PLATFORM;
	} else {
		dev_err(&chip->dev, "invalid integrity_hierarchy: %s\n", integrity_hierarchy);
		return -EINVAL;
	}

	struct tpm2_salt_key *key __free(kfree) = kzalloc_obj(*key);
	if (!key)
		return -ENOMEM;
	key->hierarchy = hierarchy;
	key->hash_alg = hash_alg;
	rc = tpm2_create_salt_key(chip, key, &handle);
	if (rc)
		return rc;

	tpm2_flush_context(chip, handle);
	chip->salt_key = no_free_ptr(key);
	return 0;
}
#endif /* CONFIG_TCG_TPM2_HMAC */
