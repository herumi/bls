# The common part of Makefile and Makefile.onelib to let mcl/Makefile build libmcl.a.
# mcl/Makefile decides how libmcl.a is built (the objects, asm/LLVM/MSM, ...).
# input:
#   MCL_DIR: the directory of mcl
#   MCL_LIB: the path of libmcl.a
#   MCL_LIB_TARGET: the name of $(MCL_LIB) in mcl/Makefile (default: lib/libmcl.a)
#   MCL_DEFS: the file to save the -D options with which libmcl.a is built
#   MCL_MAKE_OPT: the variables passed to mcl/Makefile
# output:
#   MCL_MAKE: the command to call mcl/Makefile
#   the rules of $(MCL_LIB) and $(MCL_DEFS)
MCL_LIB_TARGET?=lib/libmcl.a
MCL_DEFS_MK:=$(dir $(realpath $(lastword $(MAKEFILE_LIST))))mcl_defs.mk
MCL_MAKE=$(MAKE) -C $(MCL_DIR) $(MCL_MAKE_OPT)

# always ask mcl/Makefile whether libmcl.a is up to date
$(MCL_LIB): FORCE
	@mkdir -p $(dir $@)
	+$(MCL_MAKE) $(MCL_LIB_TARGET)

# The sources which include the headers of mcl must be compiled with the same -D options as libmcl.a
# because the layout of the classes of mcl depends on them.
# This file is updated only when the options change.
$(MCL_DEFS): FORCE
	@mkdir -p $(dir $@)
	+@$(MCL_MAKE) -s --no-print-directory -f $(MCL_DEFS_MK) print_defs > $@.tmp
	@cmp -s $@.tmp $@ || cp $@.tmp $@
	@$(RM) $@.tmp

FORCE:
