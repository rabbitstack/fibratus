/*
 * mmap.bpf.c -- mmap syscall
 */

#include <helpers/approver.h>
#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/mmap.h>
#include <helpers/path.h>
#include <helpers/syscall.h>

/*
 * void *mmap(void *addr, size_t length, int prot, int flags, int fd,
 *            off_t offset)
 */
SYSCALL_EXIT(mmap, NR_MMAP)
{
  struct file *file = NULL;
  struct approval approval;
  struct mmap_args args;
  struct arena *arena;

  mmap__read_args(sc, &args);
  if (!approval__begin(&approval, EVT_MMAP, sc)
      || !approval__check_flags(&approval, ATTR_MEM_PROTECTION, args.prot)
      || !approval__check_flags(&approval, ATTR_MMAP_FLAGS, args.flags))
    return 0;
  arena = arena__get(EVT_MMAP);
  if (!arena)
    return 0;

  if (args.flags & MAP_ANONYMOUS)
    args.fd = -1; /* ignored by the kernel */
  else
    file = extract__file(sc->task, args.fd);
  /*
   * The address passed by the caller is a hint. Errors are the only negative
   * values close to zero.
   */
  if ((u64)sc->ret < (u64)-4095)
    args.addr = sc->ret;

  /* === Parameter 1: file_path ============================================ */
  arena__store_file_param(arena, file);
  if (!approval__check_str(&approval,
                           ATTR_FILE_PATH,
                           arena,
                           RECORD_PREFIX_LEN))
    return 0;

  /* === Parameter 2: base_address ========================================= */
  arena__store_u64_param(arena, args.addr);

  /* === Parameter 3: region_size ========================================== */
  arena__store_u64_param(arena, args.len);

  /* === Parameter 4: protect ============================================== */
  arena__store_u32_param(arena, args.prot);

  /* === Parameter 5: mmap_flags =========================================== */
  arena__store_u32_param(arena, args.flags);

  /* === Parameter 6: fd =================================================== */
  arena__store_s32_param(arena, args.fd);

  /* === Parameter 7: mmap_offset ========================================== */
  arena__store_u64_param(arena, args.offset);

  arena__submit_event(arena, sc->task, EVT_MMAP, sc->nr, sc->ret);
  return 0;
}
