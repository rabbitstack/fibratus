#pragma once

#define TASK_COMM_LEN 16

enum evt_type {
	EVT_CLONE  = 1,
	EVT_FORK   = 2,
	EVT_EXECVE = 3,
	EVT_EXIT   = 4,
	EVT_OPENAT = 5,
	EVT_CONNECT = 6,
	EVT_TYPE_MAX,
};

/* Per-type schema version. Bump on any semantic change; layout is append-only. */
#define EVT_CLONE_VERSION   1
#define EVT_EXECVE_VERSION  1

enum evt_flag {
	EVT_F_TRUNCATED  = 1 << 0,  /* a blob didn't fit */
	EVT_F_ENTER_LOST = 1 << 1,  /* exit fired without matching enter args */
	EVT_F_PARTIAL    = 1 << 2,  /* a CO-RE read failed, field left zero */
};

struct evt_hdr {       /* 24 bytes, 8-aligned */
	__u64 ts;           /* bpf_ktime_get_boot_ns() */
	__u32 len;          /* total bytes: header + body + arena */
	__u16 type;
	__u8  version;
	__u8  _pad0;
	__u32 cpu;
	__u16 flags;
	__u16 _pad1;
};

struct task_ctx {      /* 56 bytes */
	__u32 pid;          /* tgid */
	__u32 tid;
	__u32 ppid;
	__u32 uid;
	__u32 gid;
	__u32 mnt_ns;
	__u64 cgroup_id;
	__u64 start_boottime;
	__u8  comm[TASK_COMM_LEN];
};

/* Reference into the arena that follows the body. Offsets are absolute
 * from the start of the event, so Go never has to know the body size. */
struct blob_ref { __u16 off; __u16 len; };
