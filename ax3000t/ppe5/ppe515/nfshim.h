#include <limits.h>
#define U64_MAX UINT64_MAX
#define CONFIG_NETFILTER_INGRESS 1
#define IS_ENABLED(x) (x)
#define __maybe_unused
#define NFPROTO_NETDEV 5
#define NFPROTO_INET 1
#define NF_NETDEV_INGRESS 0
#define NF_INET_INGRESS 5
#define smp_wmb() __atomic_thread_fence(__ATOMIC_RELEASE)
#define DEFINE_SPINLOCK(x) int x
#define __init
#define late_initcall(x)
#pragma push_macro("spin_lock_bh")
#pragma push_macro("spin_unlock_bh")
#undef spin_lock_bh
#undef spin_unlock_bh
#define spin_lock_bh(p) do {assert(!ppe_lock && ++*(p)==1);}while(0)
#define spin_unlock_bh(p) do {assert(--*(p)==0);}while(0)
struct nf_hook_ops { int hooknum, pf; };
