/*
 * bpf.bpf.c -- bpf syscall
 */

#include <helpers/approver.h>
#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/syscall.h>
#include <helpers/task.h>

/* Set in the command if there are attributes that all commands share. */
#define BPF_COMMON_ATTRS (1 << 16)

/* What a command is about. Few of them deal with both. */
struct bpf_objects
{
  const struct bpf_prog *prog;
  const struct bpf_map *map;
};

/*
 * Adds the object behind the descriptor. A link stands for the program that it
 * attaches. The files have an inode in common, so they go by their name.
 */
static __always_inline void bpf__add_object(struct bpf_objects *objects,
                                            struct task_struct *task, s32 fd)
{
  struct file *file             = extract__file(task, fd);
  struct dentry *dentry         = BPF_CORE_READ(file, f_path.dentry);
  const void *object            = BPF_CORE_READ(file, private_data);
  char name[sizeof("bpf-prog")] = {};

  if (BPF_CORE_READ(dentry, d_sb, s_magic) != ANON_INODE_FS_MAGIC)
    return;
  bpf_probe_read_kernel_str(name,
                            sizeof(name),
                            BPF_CORE_READ(dentry, d_name.name));
  if (!bpf_strncmp(name, sizeof(name), "bpf-map"))
    objects->map = object;
  else if (!bpf_strncmp(name, sizeof(name), "bpf-prog"))
    objects->prog = object;
  else if (!bpf_strncmp(name, sizeof(name), "bpf_link")
           || !bpf_strncmp(name, sizeof(name), "bpf-link"))
    objects->prog = BPF_CORE_READ((const struct bpf_link *)object, prog);
}

/*
 * Finds what the command is about. The descriptor it returns leads to what the
 * kernel has created or looked up. The other commands get the descriptor as an
 * attribute, which another thread may have altered since.
 */
static __always_inline void bpf__find_objects(struct bpf_objects *objects,
                                              const struct syscall *sc,
                                              u32 cmd,
                                              const union bpf_attr *attr)
{
  s32 fd = sc->ret;

  switch (cmd)
  {
  case BPF_MAP_CREATE:
  case BPF_PROG_LOAD:
  case BPF_OBJ_GET:
  case BPF_PROG_GET_FD_BY_ID:
  case BPF_MAP_GET_FD_BY_ID:
  case BPF_LINK_GET_FD_BY_ID:
    break;
  case BPF_LINK_CREATE:
    if (fd < 0)
      fd = attr->link_create.prog_fd;
    break;
  case BPF_RAW_TRACEPOINT_OPEN:
    if (fd < 0)
      fd = attr->raw_tracepoint.prog_fd;
    break;
  case BPF_MAP_LOOKUP_ELEM:
  case BPF_MAP_UPDATE_ELEM:
  case BPF_MAP_DELETE_ELEM:
  case BPF_MAP_GET_NEXT_KEY:
  case BPF_MAP_LOOKUP_AND_DELETE_ELEM:
  case BPF_MAP_FREEZE:
    fd = attr->map_fd;
    break;
  case BPF_MAP_LOOKUP_BATCH:
  case BPF_MAP_LOOKUP_AND_DELETE_BATCH:
  case BPF_MAP_UPDATE_BATCH:
  case BPF_MAP_DELETE_BATCH:
    fd = attr->batch.map_fd;
    break;
  case BPF_OBJ_PIN:
    fd = attr->bpf_fd;
    break;
  case BPF_OBJ_GET_INFO_BY_FD:
    fd = attr->info.bpf_fd;
    break;
  case BPF_PROG_ATTACH:
  case BPF_PROG_DETACH:
    fd = attr->attach_bpf_fd;
    break;
  case BPF_PROG_TEST_RUN:
    fd = attr->test.prog_fd;
    break;
  case BPF_PROG_BIND_MAP:
    bpf__add_object(objects, sc->task, attr->prog_bind_map.map_fd);
    fd = attr->prog_bind_map.prog_fd;
    break;
  case BPF_LINK_UPDATE:
    fd = attr->link_update.new_prog_fd;
    break;
  case BPF_LINK_DETACH:
    fd = attr->link_detach.link_fd;
    break;
  case BPF_ITER_CREATE:
    fd = attr->iter_create.link_fd;
    break;
  default:
    return;
  }
  bpf__add_object(objects, sc->task, fd);
}

/* int bpf(int cmd, union bpf_attr *attr, unsigned int size) */
SYSCALL_EXIT(bpf, NR_BPF)
{
  const u32 cmd              = syscall__arg(sc, 0) & ~BPF_COMMON_ATTRS;
  u32 size                   = syscall__arg(sc, 2);
  struct bpf_objects objects = {};
  union bpf_attr attr        = {};
  const struct bpf_prog *prog;
  const struct bpf_map *map;
  struct approval approval;
  struct arena *arena;

  if (!approval__begin(&approval, EVT_BPF, sc)
      || !approval__check_number(&approval, ATTR_BPF_CMD, cmd))
    return 0;
  arena = arena__get(EVT_BPF);
  if (!arena)
    return 0;

  if (size > sizeof(attr))
    size = sizeof(attr);
  barrier_var(size);
  if (size <= sizeof(attr))
    bpf_probe_read_user(&attr, size, (const void *)syscall__arg(sc, 1));
  bpf__find_objects(&objects, sc, cmd, &attr);
  prog = objects.prog;
  map  = objects.map;

  /* === Parameter 1: bpf_cmd ============================================== */
  arena__store_u32_param(arena, cmd);

  /* === Parameters 2 and 3: bpf_prog_type, bpf_prog_name ================== */
  if (prog)
  {
    arena__store_u32_param(arena, BPF_CORE_READ(prog, type));
    arena__store_kernel_str_param(arena, BPF_CORE_READ(prog, aux)->name);
  }
  else if (cmd == BPF_PROG_LOAD)
  {
    arena__store_u32_param(arena, attr.prog_type);
    attr.prog_name[sizeof(attr.prog_name) - 1] = '\0';
    arena__store_kernel_str_param(arena, attr.prog_name);
  }
  else
  {
    arena__store_u32_param(arena, BPF_PROG_TYPE_UNSPEC);
    arena__store_empty_param(arena);
  }

  /* === Parameters 4 and 5: bpf_map_type, bpf_map_name ==================== */
  if (map)
  {
    arena__store_u32_param(arena, BPF_CORE_READ(map, map_type));
    arena__store_kernel_str_param(arena, map->name);
  }
  else if (cmd == BPF_MAP_CREATE)
  {
    arena__store_u32_param(arena, attr.map_type);
    attr.map_name[sizeof(attr.map_name) - 1] = '\0';
    arena__store_kernel_str_param(arena, attr.map_name);
  }
  else
  {
    arena__store_u32_param(arena, BPF_MAP_TYPE_UNSPEC);
    arena__store_empty_param(arena);
  }

  arena__submit_event(arena, sc->task, EVT_BPF, sc->nr, sc->ret);
  return 0;
}
