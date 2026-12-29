#ifndef CALLSTACK_H
#define CALLSTACK_H

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/inode.h>
#include <helpers/path.h>
#include <helpers/region.h>
#include <helpers/syscall.h>
#include <maps/maps.h>

/*
 * callstack.h -- append the user callstack and the memory its frames are in.
 *
 * An address on the stack is the one behind a call, and the one in the
 * registers is behind the syscall. The memory is the one of the instruction in
 * front of it, since the next byte can belong to something else.
 *
 * All state lives in the arena, see helpers/region.h for the reason.
 */

#define CALLSTACK_SCAN 1024 /* words the search looks at. Power of two */
#define CALLSTACK_CANDIDATES 16

/* The instruction every function starts with if the CPU checks jumps. */
#define ENDBR64 0xfa1e0ff3

/* Where the call in front of an address led to. */
enum call_target
{
  CALL_NONE,      /* there is no call */
  CALL_ELSEWHERE, /* out of the module that made the syscall */
  CALL_UNKNOWN,   /* an indirect call */
  CALL_MODULE,
};

/*
 * What the callbacks get. Every function that starts a loop has its own.
 * Verifiers since 7.1 reject one that is passed down several functions.
 */
struct callstack_ctx
{
  u32 slot;
  u32 count;
};

/* == caller ============================================================= */

#define callstack__is_loader UNIQUE(callstack__is_loader)
#define callstack__is_caller UNIQUE(callstack__is_caller)
#define callstack__next_frame UNIQUE(callstack__next_frame)
#define callstack__call_leads UNIQUE(callstack__call_leads)
#define callstack__scan_word UNIQUE(callstack__scan_word)
#define callstack__search UNIQUE(callstack__search)
#define callstack__walk UNIQUE(callstack__walk)

static __always_inline bool callstack__is_code(struct arena *arena, u64 ip)
{
  return !region__lookup(arena, ip - 1)
         && arena->region.desc.flags & REGION_EXEC;
}

/* Whether it may be an address outside of the module of the syscall. */
static __always_inline bool callstack__is_outside(struct callstack *cs, u64 ip)
{
  return ip > 4096 && !(ip >> 47)
         && ip - 1 - cs->module.start >= cs->module.size;
}

/*
 * Whether the region is the dynamic loader of glibc, going by the name. The
 * one of musl is the C library as well.
 */
static __noinline bool callstack__is_loader(struct arena *arena)
{
  struct callstack *cs  = &arena->callstack;
  struct dentry *dentry = arena->region.dentry;

  cs->prefix = 0;
  if (dentry)
    bpf_probe_read_kernel(&cs->prefix,
                          sizeof(cs->prefix),
                          BPF_CORE_READ(dentry, d_name.name));
  return cs->prefix == 0x6c2d646c; /* ld-l */
}

/* Tells where the call in front of the address led to. */
static __noinline u32 callstack__call_leads(struct callstack *cs, u64 ip)
{
  u8 *code = cs->code;

  /* the memory may start right before the call */
  __builtin_memset(code, 0, sizeof(cs->code));
  if (bpf_probe_read_user(code, 8, (const void *)(ip - 8))
      && bpf_probe_read_user(&code[3], 5, (const void *)(ip - 5))
      && bpf_probe_read_user(&code[6], 2, (const void *)(ip - 2)))
    return CALL_NONE;
  if (code[3] != 0xe8 && !(code[2] == 0xff && code[3] == 0x15))
    return (code[6] == 0xff && (code[7] & 0x38) == 0x10)
                   || (code[5] == 0xff && (code[6] & 0x38) == 0x10)
                   || (code[4] == 0xff && (code[5] & 0x38) == 0x10)
                   || (code[2] == 0xff && (code[3] & 0x38) == 0x10)
                   || (code[1] == 0xff && (code[2] & 0x38) == 0x10)
               ? CALL_UNKNOWN
               : CALL_NONE;
  __builtin_memcpy(&cs->disp, &code[4], sizeof(cs->disp));
  cs->target = ip + (s64)cs->disp;
  /* the start of a function, whose neighbour ends in a call for good */
  if (!bpf_probe_read_user(&cs->prefix, sizeof(cs->prefix), (const void *)ip)
      && cs->prefix == ENDBR64)
    return CALL_NONE;
  if (code[3] == 0xe8)
  {
    if (cs->target - cs->module.start < cs->module.size)
      return CALL_MODULE;
    /* a stub that jumps to an address in the global offset table */
    if (!bpf_probe_read_user(&cs->prefix,
                             sizeof(cs->prefix),
                             (const void *)cs->target)
        && cs->prefix == ENDBR64)
      cs->target += 4;
    if (bpf_probe_read_user(code, 8, (const void *)cs->target))
      return CALL_ELSEWHERE;
    if (code[0] == 0xf2)
    {
      cs->target += 1;
      if (bpf_probe_read_user(code, 8, (const void *)cs->target))
        return CALL_ELSEWHERE;
    }
    if (code[0] != 0xff || code[1] != 0x25)
      return CALL_ELSEWHERE;
    __builtin_memcpy(&cs->disp, &code[2], sizeof(cs->disp));
    cs->target += 6 + (s64)cs->disp;
  }
  if (bpf_probe_read_user(&cs->target,
                          sizeof(cs->target),
                          (const void *)cs->target))
    return CALL_UNKNOWN;
  return cs->target - cs->module.start < cs->module.size ? CALL_MODULE
                                                         : CALL_ELSEWHERE;
}

/*
 * Whether the first word of the stack tells the caller. The loader leaves the
 * addresses of its own calls behind when it binds a function. Its name alone
 * proves nothing, because anybody can use it.
 */
static __noinline bool callstack__is_caller(struct arena *arena, u64 ip)
{
  struct callstack *cs = &arena->callstack;

  return callstack__is_outside(cs, ip) && callstack__is_code(arena, ip)
         && !(callstack__is_loader(arena)
              && callstack__call_leads(cs, ip) == CALL_ELSEWHERE);
}

/* Follows the chain of the frame pointers. Returns 1 at the end of it. */
static long callstack__next_frame(u32 i, struct callstack_ctx *c)
{
  struct arena *arena = maps__get_arena(c->slot);
  struct callstack *cs;
  u32 n;

  if (!arena)
    return 1;
  cs = &arena->callstack;
  n  = cs->frames;
  if (n >= CALLSTACK_FRAMES
      || bpf_probe_read_user(cs->frame,
                             sizeof(cs->frame),
                             (const void *)cs->fp))
    return 1;
  cs->ips[n & (CALLSTACK_FRAMES - 1)] = cs->frame[1];
  cs->frames                          = n + 1;
  if (!cs->outside && cs->frame[1] - 1 - cs->module.start >= cs->module.size)
  {
    cs->outside    = cs->frame[1];
    cs->outside_at = n;
  }
  /* the stack grows down, so the callers are above */
  if (cs->frame[0] <= cs->fp)
    return 1;
  cs->fp = cs->frame[0];
  return 0;
}

/*
 * Looks at one word of the stack. A callback that takes several at once needs
 * more than 500,000 instructions on some verifiers.
 */
static long callstack__scan_word(u32 i, struct callstack_ctx *c)
{
  struct arena *arena = maps__get_arena(c->slot);
  struct callstack *cs;
  struct stack_region *r;
  u32 leads;
  u64 word;

  if (!arena || i >= c->count)
    return 1;
  cs   = &arena->callstack;
  r    = &arena->region.desc;
  word = ((u64 *)arena->path)[i & (CALLSTACK_SCAN - 1)];
  if (!callstack__is_outside(cs, word)
      || word - cs->skip[0].start < cs->skip[0].size
      || word - cs->skip[1].start < cs->skip[1].size)
    return 0;
  /* the verifier would examine the rest once per outcome if it knew it */
  leads = callstack__call_leads(cs, word) + zero;
  if (leads == CALL_NONE)
    return 0;
  if (callstack__is_code(arena, word))
  {
    /* code without a file matters more than the right order */
    if (leads != CALL_ELSEWHERE || r->flags & REGION_ANON)
    {
      cs->ips[1] = word;
      return 1;
    }
    if (!cs->spare && !callstack__is_loader(arena))
      cs->spare = word;
  }
  /* the bytes in front of a pointer to data can look like a call */
  else if (word - r->start < r->end - r->start)
  {
    cs->skip[1].start = r->start;
    cs->skip[1].size  = r->end - r->start;
  }
  return ++cs->tried > CALLSTACK_CANDIDATES;
}

/* Searches the stack for the return address of a call into the module. */
static __noinline int callstack__search(struct arena *arena, u64 sp)
{
  struct callstack_ctx c = { .slot = arena->slot, .count = CALLSTACK_SCAN };
  struct callstack *cs   = &arena->callstack;
  struct stack_region *r = &arena->region.desc;
  u32 room               = USER_PAGE_SIZE - (sp & (USER_PAGE_SIZE - 1));

  if (bpf_probe_read_user(arena->path, CALLSTACK_SCAN * 8, (const void *)sp))
  {
    /* what can't be read is zero, such as a page nobody has touched yet */
    u32 last = USER_PAGE_SIZE - room;

    barrier_var(room);
    room &= 2 * USER_PAGE_SIZE - 1;
    barrier_var(last);
    last &= USER_PAGE_SIZE - 1;
    bpf_probe_read_user(arena->path, room, (const void *)sp);
    bpf_probe_read_user(&arena->path[room],
                        USER_PAGE_SIZE,
                        (const void *)(sp + room));
    if (last)
      bpf_probe_read_user(&arena->path[room + USER_PAGE_SIZE],
                          last,
                          (const void *)(sp + room + USER_PAGE_SIZE));
  }
  /* most pointers on the stack lead into the stack, which has no code */
  cs->skip[0].start = cs->skip[1].start = 0;
  cs->skip[0].size = cs->skip[1].size = 0;
  if (!region__lookup(arena, sp) && !(r->flags & REGION_EXEC))
  {
    cs->skip[0].start = r->start;
    cs->skip[0].size  = r->end - r->start;
  }
  bpf_loop(CALLSTACK_SCAN, callstack__scan_word, &c, 0);
  if (!cs->ips[1])
    cs->ips[1] = cs->spare;
  /* the chain of the frame pointers starts with it, so there is no doubt */
  if (cs->frames > 2 && cs->ips[1] == cs->ips[2])
    cs->ips[1] = 0;
  if (cs->ips[1])
    arena->flags |= EVT_FLAG_CALLER_GUESSED;
  return 0;
}

/*
 * Collects the addresses. The first one is where the syscall was made. The
 * second one is its caller, unless the chain of the frame pointers behind it
 * has it already.
 */
static __noinline int callstack__walk(struct arena *arena)
{
  struct task_struct *task = bpf_get_current_task_btf();
  struct pt_regs *regs     = (struct pt_regs *)bpf_task_pt_regs(task);
  struct callstack_ctx c   = { .slot = arena->slot };
  struct callstack *cs     = &arena->callstack;
  struct stack_region *r   = &arena->region.desc;
  bool alone               = false;
  u32 leads;

  cs->ips[0]       = regs->ip;
  cs->ips[1]       = 0;
  cs->frames       = 2;
  cs->regions      = 0;
  cs->fp           = regs->bp;
  cs->module.start = regs->ip - 1;
  cs->module.size  = 1;
  cs->outside      = 0;
  cs->outside_at   = 0;
  cs->tried        = 0;
  cs->spare        = 0;
  if (in_ia32_syscall(task))
    return 0;
  if (!region__lookup(arena, regs->ip - 1))
  {
    cs->module.start = r->start;
    cs->module.size  = r->end - r->start;
    /*
     * Nobody outside of the program can have called into it, and code without
     * a file tells enough on its own.
     */
    alone = r->flags & REGION_ANON || callstack__is_loader(arena)
            || r->ino == BPF_CORE_READ(task, mm, exe_file, f_inode, i_ino);
  }
  bpf_loop(CALLSTACK_FRAMES - 2, callstack__next_frame, &c, 0);
  /*
   * Most wrappers have no frame, so the first word is where they return to.
   * vfork shares the stack with the child, so glibc keeps it in a register.
   */
  if (regs->orig_ax == NR_VFORK)
    cs->word = regs->di;
  else if (bpf_probe_read_user(&cs->word,
                               sizeof(cs->word),
                               (const void *)regs->sp))
    return 0;
  if (callstack__is_caller(arena, cs->word))
  {
    cs->ips[1] = cs->word;
    return 0;
  }
  if (alone)
    return 0;
  /*
   * The chain of a module without frame pointers starts at the caller of the
   * caller. It can be trusted if it starts in the module, or if the first call
   * outside of it led there.
   */
  leads = callstack__call_leads(cs, cs->outside);
  if (leads == CALL_MODULE || (leads != CALL_NONE && cs->outside_at > 2))
    return 0;
  return callstack__search(arena, regs->sp);
}

/* == record ============================================================= */

#define callstack__is_known UNIQUE(callstack__is_known)
#define callstack__store_region UNIQUE(callstack__store_region)
#define callstack__store UNIQUE(callstack__store)

static __noinline bool callstack__is_known(struct callstack *cs, u64 ip)
{
  u32 i;

  for (i = 0; i < CALLSTACK_REGIONS && i < cs->regions; i++)
    if (ip - 1 - cs->seen[i].start < cs->seen[i].size)
      return true;
  return false;
}

/*
 * Appends the path of the file that the region is mapped from, or an empty
 * string if there is none.
 */
static __always_inline void callstack__store_path(struct arena *arena,
                                                  struct mapped_region *r)
{
  u32 start;

  if (!r->dentry || r->desc.flags & REGION_ANON)
  {
    arena__store_empty_param(arena);
    return;
  }
  start = path__resolve(arena, r->dentry, r->mnt);
  if (start < PATH_BUF_LEN - CALLSTACK_PATH_LEN)
  {
    /*
     * The name of the file matters more than where the path starts. The dots
     * keep the rest from passing for the path of another file.
     */
    start = PATH_BUF_LEN - CALLSTACK_PATH_LEN;
    __builtin_memcpy(&arena->path[start], "...", 3);
  }
  arena__store_kernel_str_param(arena, &arena->path[start]);
}

/*
 * Appends the region of a frame unless the record has it. The frames end at
 * the first address that isn't in code, because the chain leads into data if a
 * module has no frame pointers. The syscall was made in any case, even if the
 * code has changed since.
 */
static long callstack__store_region(u32 i, struct callstack_ctx *c)
{
  struct arena *arena = maps__get_arena(c->slot);
  struct callstack *cs;
  struct mapped_region *r;
  u32 n, pos;
  long err;
  u64 ip;

  if (!arena || i >= c->count)
    return 1;
  cs = &arena->callstack;
  r  = &arena->region;
  ip = cs->ips[i & (CALLSTACK_FRAMES - 1)];
  if (!ip || callstack__is_known(cs, ip))
    return 0;
  err = region__lookup(arena, ip - 1);
  if (i && !err && !(r->desc.flags & REGION_EXEC))
  {
    cs->frames = i;
    return 1;
  }
  n = cs->regions;
  if (err || n >= CALLSTACK_REGIONS)
  {
    stats__callstack_failed();
    return 0;
  }
  barrier_var(n);
  n &= ARRAY_SIZE(cs->seen) - 1;
  cs->seen[n].start = r->desc.start;
  cs->seen[n].size  = r->desc.end - r->desc.start;
  cs->regions       = n + 1;
  if (r->inode)
    r->desc.ctime = extract__ctime(r->inode);

  pos = arena__pos(arena);
  bpf_probe_read_kernel(&arena->data[pos], sizeof(r->desc), &r->desc);
  arena->pos = pos + sizeof(r->desc);
  callstack__store_path(arena, r);
  return 0;
}

/* Appends the regions, the addresses and the number of the frames. */
static __noinline int callstack__store(struct arena *arena)
{
  struct callstack *cs   = &arena->callstack;
  struct callstack_ctx c = { .slot = arena->slot };
  u32 n, pos;

  c.count = cs->frames;
  bpf_loop(CALLSTACK_FRAMES, callstack__store_region, &c, 0);
  n = cs->frames;
  barrier_var(n);
  n &= 2 * CALLSTACK_FRAMES - 1;
  if (n > CALLSTACK_FRAMES)
    n = CALLSTACK_FRAMES;
  pos = arena__pos(arena);
  bpf_probe_read_kernel(&arena->data[pos], n * sizeof(u64), cs->ips);
  arena->pos = pos + n * sizeof(u64);
  arena__store_u16_param(arena, n);
  return 0;
}

/*
 * Appends the callstack if the rules ask for it. It has to be the last thing
 * in the record.
 */
static __always_inline void arena__store_callstack(struct arena *arena,
                                                   enum event_type type)
{
  u32 start = arena->pos;

  if (!maps__wants_callstack(type))
    return;
  callstack__walk(arena);
  callstack__store(arena);
  arena__store_u16_param(arena, start);
  arena->flags |= EVT_FLAG_CALLSTACK;
}

/* == execution ========================================================== */

/*
 * The memory of the caller is gone once the kernel reports the execution. The
 * hook in programs/hooks/exec.bpf.c collects the callstack before that.
 */
static __always_inline void arena__store_pending_callstack(struct arena *arena)
{
  u64 key                     = bpf_get_current_task();
  struct pending_callstack *p = bpf_map_lookup_elem(&pending_callstacks, &key);
  u32 pos                     = arena__pos(arena);
  u32 len;

  if (!p)
    return;
  len = p->len;
  barrier_var(len);
  len &= PENDING_CALLSTACK_LEN - 1;
  if (len <= sizeof(p->data)
      && !bpf_probe_read_kernel(&arena->data[pos], len, p->data))
  {
    arena->pos = pos + len;
    arena__store_u16_param(arena, pos);
    arena->flags |= p->flags | EVT_FLAG_CALLSTACK;
  }
}

/* Discards the callstack. It has to happen however the execution ends. */
static __always_inline void callstack__clear_pending(void)
{
  u64 key = bpf_get_current_task();

  bpf_map_delete_elem(&pending_callstacks, &key);
}

#endif /* CALLSTACK_H */
