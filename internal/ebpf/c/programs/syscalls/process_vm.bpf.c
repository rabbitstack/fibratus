/*
 * process_vm.bpf.c -- process_vm_readv and process_vm_writev syscalls
 */

#include <helpers/common.h>
#include <helpers/ring.h>
#include <helpers/syscall.h>
#include <helpers/task.h>
#include <maps/maps.h>

/*
 * ssize_t process_vm_readv(pid_t pid,
 *                          const struct iovec *lvec, unsigned long liovcnt,
 *                          const struct iovec *rvec, unsigned long riovcnt,
 *                          unsigned long flags)
 */
static __always_inline int submit_process_vm(const struct syscall *sc,
                                             enum event_type type)
{
  /* the first remote vector consists of the address and the length */
  u64 rvec = syscall__arg(sc, 3);
  struct ring ring;

  if (!maps__is_wanted(type, sc->task->tgid)
      || !ring__reserve_event(&ring,
                              sc->task,
                              type,
                              sc->nr,
                              sc->ret,
                              sizeof(s32) + 2 * sizeof(u64)))
    return 0;

  /* === Parameter 1: target_pid =========================================== */
  ring__store_s32_param(&ring,
                        extract__target_pid(sc->task, syscall__arg(sc, 0)));

  /* === Parameter 2: base_address ========================================= */
  ring__store_u64_param(&ring, read_user_ptr(rvec, 0, sc->ptr32));

  /* === Parameter 3: region_size ========================================== */
  ring__store_u64_param(&ring, read_user_ptr(rvec, 1, sc->ptr32));

  ring__submit_event(&ring);
  return 0;
}

SYSCALL_EXIT(process_vm_readv, NR_PROCESS_VM_READV)
{
  return submit_process_vm(sc, EVT_PROCESS_VM_READ);
}

SYSCALL_EXIT(process_vm_writev, NR_PROCESS_VM_WRITEV)
{
  return submit_process_vm(sc, EVT_PROCESS_VM_WRITE);
}
