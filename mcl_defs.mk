# Print the -D options with which mcl/Makefile builds its library.
# Usage: make -C $(MCL_DIR) -f $(BLS_DIR)/mcl_defs.mk print_defs <the same variables as the build of libmcl.a>
# MCL_FP_BIT and MCL_FR_BIT are excluded because the headers of bls define them.
# See mcl.mk.
include Makefile
print_defs:
	@echo $(filter-out -DMCL_FP_BIT=% -DMCL_FR_BIT=%,$(filter -D%,$(CFLAGS)))
.PHONY: print_defs
