// SPDX-License-Identifier: GPL-2.0
/* Key types for the NFSv4 idmapper. */

#include <linux/key-type.h>
#include <linux/module.h>
#include <keys/user-type.h>

#include "nfs4idmap.h"

struct key_type key_type_id_resolver = {
	.name		= "id_resolver",
	.preparse	= user_preparse,
	.free_preparse	= user_free_preparse,
	.instantiate	= generic_key_instantiate,
	.revoke		= user_revoke,
	.destroy	= user_destroy,
	.describe	= user_describe,
	.read		= user_read,
};
EXPORT_SYMBOL_GPL(key_type_id_resolver);

static int nfs_idmap_request_legacy(struct key *authkey, void *aux)
{
	struct nfs_idmap_request *request = aux;

	/* Only the NFS client supplies a pipe for a legacy request. */
	if (!request) {
		complete_request_key(authkey, -ENOKEY);
		return -ENOKEY;
	}

	/* The caller in nfsv4 owns the request until this call returns. */
	return request->upcall(authkey, request->idmap);
}

struct key_type key_type_id_resolver_legacy = {
	.name		= "id_legacy",
	.preparse	= user_preparse,
	.free_preparse	= user_free_preparse,
	.instantiate	= generic_key_instantiate,
	.revoke		= user_revoke,
	.destroy	= user_destroy,
	.describe	= user_describe,
	.read		= user_read,
	.request_key	= nfs_idmap_request_legacy,
};
EXPORT_SYMBOL_GPL(key_type_id_resolver_legacy);

static int __init nfs_idmap_keys_init(void)
{
	int ret;

	ret = register_key_type(&key_type_id_resolver);
	if (ret)
		return ret;
	ret = register_key_type(&key_type_id_resolver_legacy);
	if (ret)
		unregister_key_type(&key_type_id_resolver);
	return ret;
}

static void __exit nfs_idmap_keys_exit(void)
{
	unregister_key_type(&key_type_id_resolver_legacy);
	unregister_key_type(&key_type_id_resolver);
}

module_init(nfs_idmap_keys_init);
module_exit(nfs_idmap_keys_exit);

MODULE_DESCRIPTION("NFSv4 idmapper key types");
MODULE_LICENSE("GPL");
