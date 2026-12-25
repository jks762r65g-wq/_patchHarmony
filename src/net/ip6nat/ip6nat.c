// SPDX-License-Identifier: GPL-2.0-only
/*
 * droid_lkm_ip6nat: ip6tables legacy nat table for stock GKI kernels
 * built without CONFIG_IP6_NF_NAT.
 *
 * Ported from net/ipv6/netfilter/ip6table_nat.c. One source covers the 5.10,
 * 5.15, 6.1, 6.6, 6.12 and 6.18 KMIs; the xtables API changes between them
 * are selected with LINUX_VERSION_CODE below.
 * Differences from upstream:
 *   - module and pr_fmt name are droid_lkm_ip6nat
 *   - init returns -EEXIST when the kernel already provides the table,
 *     leaving the native implementation in charge
 *
 * Original copyright follows below.
 */

/*
 * Copyright (c) 2011 Patrick McHardy <kaber@trash.net>
 *
 * Based on Rusty Russell's IPv4 NAT code. Development of IPv6 NAT
 * funded by Astaro.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/module.h>
#include <linux/version.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv6.h>
#include <linux/netfilter_ipv6/ip6_tables.h>
#include <linux/ipv6.h>
#include <net/ipv6.h>
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0)
#include <net/net_namespace.h>
#endif

#include <net/netfilter/nf_nat.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0)
static int __net_init ip6table_nat_table_init(struct net *net);
#else
struct ip6table_nat_pernet {
	struct nf_hook_ops *nf_nat_ops;
	bool table_registered;
};

static unsigned int ip6table_nat_net_id __read_mostly;
#endif

static const struct xt_table nf_nat_ipv6_table = {
	.name		= "nat",
	.valid_hooks	= (1 << NF_INET_PRE_ROUTING) |
			  (1 << NF_INET_POST_ROUTING) |
			  (1 << NF_INET_LOCAL_OUT) |
			  (1 << NF_INET_LOCAL_IN),
	.me		= THIS_MODULE,
	.af		= NFPROTO_IPV6,
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0)
	.table_init	= ip6table_nat_table_init,
#endif
};

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 1, 0)
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0)
static unsigned int ip6table_nat_do_chain(void *priv,
					  struct sk_buff *skb,
					  const struct nf_hook_state *state)
{
	return ip6t_do_table(skb, state, state->net->ipv6.ip6table_nat);
}
#else
static unsigned int ip6table_nat_do_chain(void *priv,
					  struct sk_buff *skb,
					  const struct nf_hook_state *state)
{
	return ip6t_do_table(skb, state, priv);
}
#endif
#define DROID_LKM_IP6NAT_HOOK	ip6table_nat_do_chain
#else
#define DROID_LKM_IP6NAT_HOOK	ip6t_do_table
#endif

static const struct nf_hook_ops nf_nat_ipv6_ops[] = {
	{
		.hook		= DROID_LKM_IP6NAT_HOOK,
		.pf		= NFPROTO_IPV6,
		.hooknum	= NF_INET_PRE_ROUTING,
		.priority	= NF_IP6_PRI_NAT_DST,
	},
	{
		.hook		= DROID_LKM_IP6NAT_HOOK,
		.pf		= NFPROTO_IPV6,
		.hooknum	= NF_INET_POST_ROUTING,
		.priority	= NF_IP6_PRI_NAT_SRC,
	},
	{
		.hook		= DROID_LKM_IP6NAT_HOOK,
		.pf		= NFPROTO_IPV6,
		.hooknum	= NF_INET_LOCAL_OUT,
		.priority	= NF_IP6_PRI_NAT_DST,
	},
	{
		.hook		= DROID_LKM_IP6NAT_HOOK,
		.pf		= NFPROTO_IPV6,
		.hooknum	= NF_INET_LOCAL_IN,
		.priority	= NF_IP6_PRI_NAT_SRC,
	},
};

static int ip6t_nat_register_lookups(struct net *net)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0)
	int i, ret;

	for (i = 0; i < ARRAY_SIZE(nf_nat_ipv6_ops); i++) {
		ret = nf_nat_ipv6_register_fn(net, &nf_nat_ipv6_ops[i]);
		if (ret) {
			while (i)
				nf_nat_ipv6_unregister_fn(net, &nf_nat_ipv6_ops[--i]);

			return ret;
		}
	}

	return 0;
#else
	struct ip6table_nat_pernet *xt_nat_net;
	struct nf_hook_ops *ops;
	struct xt_table *table;
	int i, ret;

	table = xt_find_table(net, NFPROTO_IPV6, "nat");
	if (WARN_ON_ONCE(!table))
		return -ENOENT;

	xt_nat_net = net_generic(net, ip6table_nat_net_id);
	ops = kmemdup(nf_nat_ipv6_ops, sizeof(nf_nat_ipv6_ops), GFP_KERNEL);
	if (!ops)
		return -ENOMEM;

	for (i = 0; i < ARRAY_SIZE(nf_nat_ipv6_ops); i++) {
		ops[i].priv = table;
		ret = nf_nat_ipv6_register_fn(net, &ops[i]);
		if (ret) {
			while (i)
				nf_nat_ipv6_unregister_fn(net, &ops[--i]);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
			kfree_rcu(ops, rcu);
#else
			kfree(ops);
#endif
			return ret;
		}
	}

	xt_nat_net->nf_nat_ops = ops;
	return 0;
#endif
}

static void ip6t_nat_unregister_lookups(struct net *net)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0)
	int i;

	for (i = 0; i < ARRAY_SIZE(nf_nat_ipv6_ops); i++)
		nf_nat_ipv6_unregister_fn(net, &nf_nat_ipv6_ops[i]);
#else
	struct ip6table_nat_pernet *xt_nat_net = net_generic(net, ip6table_nat_net_id);
	struct nf_hook_ops *ops = xt_nat_net->nf_nat_ops;
	int i;

	if (!ops)
		return;

	xt_nat_net->nf_nat_ops = NULL;
	for (i = 0; i < ARRAY_SIZE(nf_nat_ipv6_ops); i++)
		nf_nat_ipv6_unregister_fn(net, &ops[i]);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	kfree_rcu(ops, rcu);
#else
	kfree(ops);
#endif
#endif
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0)
static int __net_init ip6table_nat_table_init(struct net *net)
{
	struct ip6t_replace *repl;
	int ret;

	if (net->ipv6.ip6table_nat)
		return 0;

	repl = ip6t_alloc_initial_table(&nf_nat_ipv6_table);
	if (repl == NULL)
		return -ENOMEM;
	ret = ip6t_register_table(net, &nf_nat_ipv6_table, repl,
				  NULL, &net->ipv6.ip6table_nat);
	if (ret < 0) {
		kfree(repl);
		return ret;
	}

	ret = ip6t_nat_register_lookups(net);
	if (ret < 0) {
		ip6t_unregister_table(net, net->ipv6.ip6table_nat, NULL);
		net->ipv6.ip6table_nat = NULL;
	}
	kfree(repl);
	return ret;
}
#else
static int ip6table_nat_table_init(struct net *net)
{
	struct ip6table_nat_pernet *xt_nat_net = net_generic(net, ip6table_nat_net_id);
	struct ip6t_replace *repl;
	int ret;

	repl = ip6t_alloc_initial_table(&nf_nat_ipv6_table);
	if (repl == NULL)
		return -ENOMEM;
	ret = ip6t_register_table(net, &nf_nat_ipv6_table, repl,
				  NULL);
	if (ret < 0) {
		kfree(repl);
		return ret;
	}

	ret = ip6t_nat_register_lookups(net);
	if (ret < 0) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
		xt_unregister_table_pre_exit(net, NFPROTO_IPV6, "nat");
		synchronize_rcu();
#endif
		ip6t_unregister_table_exit(net, "nat");
	} else {
		xt_nat_net->table_registered = true;
	}

	kfree(repl);
	return ret;
}
#endif

static void __net_exit ip6table_nat_net_pre_exit(struct net *net)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0)
	if (net->ipv6.ip6table_nat)
		ip6t_nat_unregister_lookups(net);
#else
	struct ip6table_nat_pernet *xt_nat_net = net_generic(net, ip6table_nat_net_id);

	if (!xt_nat_net->table_registered)
		return;
	ip6t_nat_unregister_lookups(net);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	xt_unregister_table_pre_exit(net, NFPROTO_IPV6, "nat");
#endif
#endif
}

static void __net_exit ip6table_nat_net_exit(struct net *net)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0)
	if (!net->ipv6.ip6table_nat)
		return;
	ip6t_unregister_table_exit(net, net->ipv6.ip6table_nat);
	net->ipv6.ip6table_nat = NULL;
#else
	struct ip6table_nat_pernet *xt_nat_net = net_generic(net, ip6table_nat_net_id);

	/* Only tear down a table this module registered; a failed template
	 * registration must leave a native ip6 nat table untouched.
	 */
	if (!xt_nat_net->table_registered)
		return;
	xt_nat_net->table_registered = false;
	ip6t_unregister_table_exit(net, "nat");
#endif
}

static struct pernet_operations ip6table_nat_net_ops = {
	.pre_exit = ip6table_nat_net_pre_exit,
	.exit	= ip6table_nat_net_exit,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
	.id	= &ip6table_nat_net_id,
	.size	= sizeof(struct ip6table_nat_pernet),
#endif
};

static int __init droid_lkm_ip6nat_init(void)
{
	int ret;

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0)
	if (init_net.ipv6.ip6table_nat) {
		pr_info("IPv6 nat table already provided by this kernel, skipping\n");
		return -EEXIST;
	}

	ret = register_pernet_subsys(&ip6table_nat_net_ops);
	if (ret)
		return ret;

	ret = ip6table_nat_table_init(&init_net);
	if (ret) {
		unregister_pernet_subsys(&ip6table_nat_net_ops);
		pr_err("init IPv6 nat table failed: %d\n", ret);
		return ret;
	}
#else
	/* net->gen->ptr[ip6table_nat_net_id] must be allocated
	 * before calling ip6t_nat_register_lookups().
	 */
	ret = register_pernet_subsys(&ip6table_nat_net_ops);
	if (ret < 0)
		return ret;

	ret = xt_register_template(&nf_nat_ipv6_table,
				   ip6table_nat_table_init);
	if (ret) {
		unregister_pernet_subsys(&ip6table_nat_net_ops);
		if (ret == -EBUSY || ret == -EEXIST) {
			pr_info("IPv6 nat table already provided by this kernel, skipping\n");
			return -EEXIST;
		}
		pr_err("register IPv6 nat template failed: %d\n", ret);
		return ret;
	}
#endif
	pr_info("IPv6 nat table registered\n");
	return 0;
}

static void __exit droid_lkm_ip6nat_exit(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
	xt_unregister_template(&nf_nat_ipv6_table);
#endif
	unregister_pernet_subsys(&ip6table_nat_net_ops);
}

module_init(droid_lkm_ip6nat_init);
module_exit(droid_lkm_ip6nat_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Ip6tables legacy nat table (ported to droid_lkm_ip6nat)");
