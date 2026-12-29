/*
 * mprotect.bpf.c -- mprotect and pkey_mprotect syscalls
 */

#include <helpers/approver.h>
#include <helpers/arena.h>
#include <helpers/callstack.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/syscall.h>
#include <maps/maps.h>

static __always_inline int submit_mprotect(const struct syscall *sc)
{
  const u32 prot = syscall__arg(sc, 2);
  const u32 key  = bpf_get_current_pid_tgid();
  const struct pending_region *region;
  struct approval approval;
  struct arena *arena;

  if (!approval__begin(&approval, EVT_MPROTECT, sc)
      || !approval__check_flags(&approval, ATTR_MEM_PROTECTION, prot))
    goto out;
  arena = arena__get(EVT_MPROTECT);
  if (!arena)
    goto out;
  region = bpf_map_lookup_elem(&pending_regions, &key);

  /* === Parameter 1: file_path ============================================ */
  arena__store_mapped_file_param(arena,
                                 region ? (struct file *)region->file : NULL);
  if (!approval__check_str(&approval,
                           ATTR_FILE_PATH,
                           arena,
                           RECORD_PREFIX_LEN))
    goto out;

  /* === Parameter 2: base_address ========================================= */
  arena__store_u64_param(arena, syscall__arg(sc, 0));

  /* === Parameter 3: region_size ========================================== */
  arena__store_u64_param(arena, syscall__arg(sc, 1));

  /* === Parameter 4: protect ============================================== */
  arena__store_u32_param(arena, prot);

  /* === Parameter 5: old_protect ========================================== */
  arena__store_s32_param(arena, region ? region->protect : -1);

  arena__store_callstack(arena, EVT_MPROTECT);
  arena__submit_event(arena, sc->task, EVT_MPROTECT, sc->nr, sc->ret);
out:
  bpf_map_delete_elem(&pending_regions, &key);
  return 0;
}

/* int mprotect(void *addr, size_t len, int prot) */
SYSCALL_EXIT(mprotect, NR_MPROTECT) { return submit_mprotect(sc); }

/* int pkey_mprotect(void *addr, size_t len, int prot, int pkey) */
SYSCALL_EXIT(pkey_mprotect, NR_PKEY_MPROTECT) { return submit_mprotect(sc); }
