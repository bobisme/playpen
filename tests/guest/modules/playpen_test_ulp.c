// SPDX-License-Identifier: GPL-2.0-only
// A TCP upper-layer protocol that changes nothing, for tests/guest_send_backstop.rs (bn-sfo4): a socket
// given it keeps tcp_prot and sends through tcp_sendmsg, so only the sensor's ULP term sorts it as
// unhooked. tests/guest/stage/guest_send_backstop.sh builds it against the running kernel's build tree;
// only a test guest loads it.
#include <linux/module.h>
#include <net/tcp.h>

static int ptu_init(struct sock *sk)
{
	return 0;
}

static void ptu_release(struct sock *sk)
{
}

static struct tcp_ulp_ops ptu_ops __read_mostly = {
	.name = "playpen_test",
	.owner = THIS_MODULE,
	.init = ptu_init,
	.release = ptu_release,
};

static int __init ptu_load(void)
{
	return tcp_register_ulp(&ptu_ops);
}

static void __exit ptu_unload(void)
{
	tcp_unregister_ulp(&ptu_ops);
}

module_init(ptu_load);
module_exit(ptu_unload);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("playpen test: a TCP upper-layer protocol that keeps tcp_prot");
