ifeq ($(findstring MINGW64,$(shell uname -s)),MINGW64)
  # cgo accepts not '/c/path' but 'c:/path'
  PWD=$(shell pwd|sed s'@^/\([a-z]\)/@\1:/@')
else
  PWD=$(shell pwd)
endif
MCL_DIR?=$(PWD)/mcl
include $(MCL_DIR)/common.mk
LIB_DIR=lib
OBJ_DIR=obj
EXE_DIR=bin
CFLAGS += -std=c++11
LDFLAGS += -lpthread

MCL_FP_BIT?=384
MCL_FR_BIT?=256
ifeq ($(MCL_FP_BIT)_$(MCL_FR_BIT),256_256)
  MCL_SUF=256
endif
ifeq ($(MCL_FP_BIT)_$(MCL_FR_BIT),384_256)
  MCL_SUF=384_256
endif
ifeq ($(MCL_FP_BIT)_$(MCL_FR_BIT),384_384)
  MCL_SUF=384
endif

#CFLAGS+=-DMCL_FP_BIT=$(MCL_FP_BIT)
#CFLAGS+=-DMCL_FR_BIT=$(MCL_FR_BIT)

MCL_SNAME=mcl
ifeq ($(MCL_SUF),256)
SRC_SRC=bls_c256.cpp
TEST_SRC=bls256_test.cpp bls_c256_test.cpp
endif
ifeq ($(MCL_SUF),384_256)
SRC_SRC=bls_c384_256.cpp
TEST_SRC=bls384_256_test.cpp bls_c384_256_test.cpp
SAMPLE_SRC=bls_smpl.cpp bls12_381_smpl.cpp
endif
ifeq ($(MCL_SUF),384)
SRC_SRC=bls_c384.cpp
TEST_SRC=bls384_test.cpp bls_c384_test.cpp
endif

CFLAGS+=-I$(MCL_DIR)/include
ifeq ($(BLS_ETH),1)
  CFLAGS+=-DBLS_ETH
endif

BLS_LIB=$(LIB_DIR)/libbls$(MCL_SUF).a
BL_SNAME=bls$(MCL_SUF)
BLS_SLIB=$(LIB_DIR)/lib$(BLS_SNAME).$(LIB_SUF)
all: $(BLS_LIB) $(BLS_SLIB)

# mcl/Makefile builds libmcl.a (see mcl/use_mcl.mk)
# MCL_LIB is $(MCL_DIR)/lib/libmcl.a
MCL_DEFS=$(OBJ_DIR)/mcl_defs.txt
# the headers of bls define MCL_FP_BIT and MCL_FR_BIT
MCL_DEFS_EXCLUDE=-DMCL_FP_BIT=% -DMCL_FR_BIT=%
MCL_MAKE_OPT=MCL_FP_BIT=$(MCL_FP_BIT) MCL_FR_BIT=$(MCL_FR_BIT)
include $(MCL_DIR)/use_mcl.mk

$(BLS_LIB): $(OBJ_DIR)/bls_c$(MCL_SUF).o
	$(AR) $(ARFLAGS) $@ $<

ifneq ($(findstring $(OS),mac/mingw64),)
  COMMON_LIB=$(GMP_LIB) $(OPENSSL_LIB) -lstdc++
  BLS_SLIB_LDFLAGS+=$(COMMON_LIB)
endif
ifeq ($(OS),mingw64)
  CFLAGS+=-I$(MCL_DIR)
  BLS_SLIB_LDFLAGS+=-Wl,--out-implib,$(LIB_DIR)/lib$(BLS_SNAME).a
endif
$(BLS_SLIB): $(OBJ_DIR)/bls_c$(MCL_SUF).o $(MCL_LIB)
	$(PRE)$(CXX) -shared -o $@ $< -L$(MCL_DIR)/lib -l$(MCL_SNAME) $(LDFLAGS) $(BLS_SLIB_LDFLAGS)

VPATH=test sample src

.SUFFIXES: .cpp .d .exe

$(OBJ_DIR)/%.o: %.cpp $(MCL_DEFS)
	$(PRE)$(CXX) $(CFLAGS) `cat $(MCL_DEFS)` -c $< -o $@ -MMD -MP -MF $(@:.o=.d)

$(EXE_DIR)/%$(MCL_SUF)_test.exe: $(OBJ_DIR)/%$(MCL_SUF)_test.o $(BLS_LIB) $(MCL_LIB)
	$(PRE)$(CXX) $< -o $@ $(BLS_LIB) -L$(MCL_DIR)/lib -l$(MCL_SNAME) $(LDFLAGS)

# sample exe links libbls384_256.a
$(EXE_DIR)/%.exe: $(OBJ_DIR)/%.o $(BLS_LIB) $(MCL_LIB)
	$(PRE)$(CXX) $< -o $@ $(BLS_LIB) -L$(MCL_DIR)/lib -l$(MCL_SNAME) $(LDFLAGS)
ifeq ($(OS),mac)
	install_name_tool bin/bls_smpl.exe -change lib/lib$(MCL_SNAME).dylib $(MCL_DIR)/lib/lib$(MCL_SNAME).dylib
endif

SAMPLE_EXE=$(addprefix $(EXE_DIR)/,$(SAMPLE_SRC:.cpp=.exe))
sample: $(SAMPLE_EXE)

TEST_EXE=$(addprefix $(EXE_DIR)/,$(TEST_SRC:.cpp=.exe))
ifeq ($(OS),mac)
  LIBPATH_KEY=DYLD_LIBRARY_PATH
else
  LIBPATH_KEY=LD_LIBRARY_PATH
endif
test_ci: $(TEST_EXE)
#	@sh -ec 'for i in $(TEST_EXE); do echo $$i; env PATH=$$PATH:$(MCL_DIR)/lib $(LIBPATH_KEY)=$(MCL_DIR)/lib LSAN_OPTIONS=verbosity=1 log_threads=1 $$i; done'
	@sh -ec 'for i in $(TEST_EXE); do echo $$i; env PATH=$$PATH:$(MCL_DIR)/lib $(LIBPATH_KEY)=$(MCL_DIR)/lib $$i; done'
ifeq ($(MCL_SUF),384_256)
	$(MAKE) sample_test
endif

test: $(TEST_EXE)
	@echo test $(TEST_EXE)
	@sh -ec 'for i in $(TEST_EXE); do env PATH=$$PATH:$(MCL_DIR)/lib $(LIBPATH_KEY)=$(MCL_DIR)/lib $$i|grep "ctest:name"; done' > result.txt
	@grep -v "ng=0, exception=0" result.txt; if [ $$? -eq 1 ]; then echo "all unit tests succeed"; else exit 1; fi
ifeq ($(MCL_SUF),384_256)
	$(MAKE) sample_test
endif

sample_test: $(EXE_DIR)/bls_smpl.exe
	env PATH=$$PATH:$(MCL_DIR)/lib $(LIBPATH_KEY)=$(MCL_DIR)/lib python3 bls_smpl.py

test_eth: bin/bls_c384_256_test.exe
	bin/bls_c384_256_test.exe

clean:
	make -C $(MCL_DIR) clean
	$(RM) $(OBJ_DIR)/*.d $(OBJ_DIR)/*.o $(MCL_DEFS) $(EXE_DIR)/*.exe $(LIB_DIR)/*.a $(LIB_DIR)/*.$(LIB_SUF) $(LIB_DIR)/*. $(GEN_EXE) $(ASM_SRC) $(ASM_OBJ) $(LLVM_SRC)

ALL_SRC=$(SRC_SRC) $(TEST_SRC) $(SAMPLE_SRC)
DEPEND_FILE=$(addprefix $(OBJ_DIR)/, $(ALL_SRC:.cpp=.d))
-include $(DEPEND_FILE)

PREFIX?=/usr/local
prefix?=$(PREFIX)
includedir?=$(prefix)/include
libdir?=$(prefix)/lib
INSTALL?=install
INSTALL_DATA?=$(INSTALL) -m 644
install: lib/libbls256.a lib/libbls256.$(LIB_SUF) lib/libbls384.a lib/libbls384.$(LIB_SUF) lib/libbls384_256.a lib/libbls384_256.$(LIB_SUF)
	$(MKDIR) $(DESTDIR)$(includedir)/bls $(DESTDIR)$(libdir)
	$(INSTALL_DATA) include/bls/*.h* $(DESTDIR)$(includedir)/bls
	$(INSTALL_DATA) lib/libbls*.a $(DESTDIR)$(libdir)
	$(INSTALL) -m 755 lib/libbls*.$(LIB_SUF) $(DESTDIR)$(libdir)

.PHONY: test

# don't remove these files automatically
.SECONDARY: $(addprefix $(OBJ_DIR)/, $(ALL_SRC:.cpp=.o))

