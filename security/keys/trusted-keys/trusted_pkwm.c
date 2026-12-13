// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2025 IBM Corporation, Srish Srinivasan <ssrish@linux.ibm.com>
 */

#include <keys/trusted_pkwm.h>
#include <linux/key-type.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <asm/plpks.h>

static int getoptions(char *datablob, u16 *wrap_flags)
{
	bool seen = false;
	char *p;

	while ((p = strsep(&datablob, " \t"))) {
		size_t len;

		if (!*p)
			continue;
		len = str_has_prefix(p, "wrap_flags=");
		if (seen || !len || kstrtou16(p + len, 16, wrap_flags) || *wrap_flags > 2)
			return -EINVAL;
		seen = true;
	}
	return 0;
}

static int trusted_pkwm_seal(struct trusted_key_payload *p, char *datablob)
{
	u16 wrap_flags = 0;
	u32 output_len;
	int rc;

	rc = getoptions(datablob, &wrap_flags);
	if (rc)
		return rc;
	pr_debug("wrap_flags=%x\n", wrap_flags);

	u8 *input_buf __free(kfree_sensitive) = kmalloc(ALIGN(p->key_len, SZ_4K), GFP_KERNEL);
	if (!input_buf)
		return -ENOMEM;
	memcpy(input_buf, p->key, p->key_len);

	u8 *output_buf __free(kfree) = NULL;

	rc = plpks_wrap_object(&input_buf, p->key_len, wrap_flags, &output_buf, &output_len);
	if (rc) {
		pr_err("Wrapping of payload key failed: %d\n", rc);
		return rc;
	}
	if (output_len > p->blob_size)
		return -E2BIG;
	memcpy(p->blob, output_buf, output_len);
	p->blob_len = output_len;
	dump_payload(p);
	return 0;
}

static int trusted_pkwm_unseal(struct trusted_key_payload *p, char *datablob)
{
	u32 output_len;
	int rc;

	u8 *input_buf __free(kfree) = kmalloc(ALIGN(p->blob_len, SZ_4K), GFP_KERNEL);
	if (!input_buf)
		return -ENOMEM;
	memcpy(input_buf, p->blob, p->blob_len);

	u8 *output_buf __free(kfree_sensitive) = NULL;

	rc = plpks_unwrap_object(&input_buf, p->blob_len, &output_buf, &output_len);
	if (rc) {
		pr_err("Unwrapping of payload failed: %d\n", rc);
		return rc;
	}
	if (output_len > MAX_KEY_SIZE)
		return -E2BIG;
	memcpy(p->key, output_buf, output_len);
	p->key_len = output_len;
	dump_payload(p);
	return 0;
}

static int trusted_pkwm_init(void)
{
	int ret;

	if (!plpks_wrapping_is_supported()) {
		pr_err("H_PKS_WRAP_OBJECT interface not supported\n");
		return -ENODEV;
	}

	ret = plpks_gen_wrapping_key();
	if (ret) {
		pr_err("Failed to generate default wrapping key\n");
		return -EINVAL;
	}

	return register_key_type(&key_type_trusted);
}

static void trusted_pkwm_exit(void)
{
	unregister_key_type(&key_type_trusted);
}

struct trusted_key_ops pkwm_trusted_key_ops = {
	.init = trusted_pkwm_init,
	.seal = trusted_pkwm_seal,
	.unseal = trusted_pkwm_unseal,
	.exit = trusted_pkwm_exit,
};
