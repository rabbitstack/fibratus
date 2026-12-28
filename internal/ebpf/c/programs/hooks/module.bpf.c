/*
 * module.bpf.c -- the kernel module that is being loaded or removed
 *
 * See helpers/pending.h for the purpose of the hooks.
 */

#include <helpers/common.h>
#include <helpers/pending.h>
#include <helpers/preempt.h>

/* Runs before the kernel reads a file for its own purposes. */
SEC("fentry/security_kernel_read_file")
int BPF_PROG(security_kernel_read_file, struct file *file,
             enum kernel_read_file_id id)
{
  preempt__guard();
  /* a module may load firmware as it initializes */
  if (id != READING_FIRMWARE && pending__syscall() == NR_FINIT_MODULE)
    pending__keep_path(PENDING_PATH, file->f_path.mnt, file->f_path.dentry);
  return 0;
}

/*
 * Runs before the module initializes. The kernel has already taken apart its
 * copy of the parameters, so there is no use in keeping them.
 */
SEC("tp_btf/module_load")
int BPF_PROG(module_load, struct module *mod)
{
  preempt__guard();
  u32 nr = pending__syscall();

  if (nr == NR_INIT_MODULE || nr == NR_FINIT_MODULE)
    pending__keep_str(PENDING_MODULE_NAME, mod->name);
  return 0;
}

/* Runs when nobody uses the module anymore. */
SEC("tp_btf/module_free")
int BPF_PROG(module_free, struct module *mod)
{
  preempt__guard();
  if (pending__syscall() == NR_DELETE_MODULE)
    pending__keep_str(PENDING_MODULE_NAME, mod->name);
  return 0;
}
