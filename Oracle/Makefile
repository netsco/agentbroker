# Headless build of the upstream Password Safe core (no wxWidgets) on macOS,
# plus the upstream googletest suite and the pwsoracle JSON CLI.
#
#   make            # both configs of libcore.a/libos.a, coretest, bin/pwsoracle
#   make test       # build and run the upstream tests (debug config)
#   make test-release  # same suite against the release libs, minus death tests
#   make selftest   # pwsoracle round-trip self-test
#   make clean
#
# Two configurations are built from the same sources:
#   debug   (-O0 -g, DEBUG/_DEBUG, asserts on)  -> build/debug/lib, coretest
#   release (-O2, NDEBUG, asserts off)          -> build/release/lib, pwsoracle
# The upstream death tests need asserts; the oracle must not abort on a
# damaged file, so it uses release semantics like a shipped pwsafe.
#
# Override UPSTREAM if the pwsafe clone lives elsewhere, e.g.
#   make UPSTREAM=/path/to/pwsafe
# A relative UPSTREAM is resolved against this directory. Nothing is ever
# written under UPSTREAM.

ORACLE          := $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
UPSTREAM        ?= ../upstream/pwsafe
UP              := $(abspath $(if $(filter /%,$(UPSTREAM)),$(UPSTREAM),$(ORACLE)/$(UPSTREAM)))
HOMEBREW_PREFIX ?= /opt/homebrew

BUILD   := $(ORACLE)/build
GEN     := $(BUILD)/gen
TESTDIR := $(BUILD)/test
RUNDIR  := $(BUILD)/run
BINDIR  := $(ORACLE)/bin

ifeq ($(origin CXX),default)
CXX := clang++
endif
PERL ?= perl

# Defines from the core/os targets in Xcode/pwsafe-xcode6.xcodeproj, minus
# __WXMAC__, __WXOSX_COCOA__ and wxDEBUG_LEVEL (only meaningful with real wx;
# unused by core and os). NO_YUBI as in the Debug-no-yubi configuration.
# C++20 as upstream (CLANG_CXX_LANGUAGE_STANDARD, CMAKE_CXX_STANDARD); the
# tests use std::map::contains.
COMMON_DEFS := -DUNICODE -D_LARGE_FILES -D_FILE_OFFSET_BITS=64 \
               -DPUGIXML_WCHAR_MODE -DPUGIXML_NO_XPATH -DNO_YUBI
DEBUG_FLAGS   := -g -O0 -DDEBUG -D_DEBUG
RELEASE_FLAGS := -O2 -DNDEBUG

INCS := -I$(ORACLE)/wxstub -I$(GEN) -I$(UP)/src/core -I$(UP)/src
BREW_INC := -I$(HOMEBREW_PREFIX)/include
BASE_CXXFLAGS := -std=c++20 -Wall -Wno-overloaded-virtual $(COMMON_DEFS) $(INCS)
FRAMEWORKS := -framework CoreFoundation -framework CoreServices \
              -framework ApplicationServices -framework Carbon

# --- core: source list from the pbxproj "core" target's Sources phase ------
CORE_SRC := \
  CheckVersion Command CoreAlias CoreImpExp CoreOtherDB CustomFields \
  ExpiredList Item ItemAtt ItemData ItemField Match PolicyManager \
  PWCharPool PWHistory PWPolicy PWSAuxParse PWScore PWSdirs PWSfile \
  PWSfileHeader PWSfileV1V2 PWSfileV3 PWSfileV4 PWSFilters PWSLog \
  PWSprefs PWSrand PWStime PWSversion Report RUEList StringX SysInfo \
  TotpCore UnknownField UTF8Conv Util Validate VerifyFormat XMLprefs \
  crypto/AES crypto/BlowFish crypto/KeyWrap crypto/pbkdf2 crypto/sha1 \
  crypto/sha256 crypto/TwoFish crypto/external/Chromium/base32 \
  pugixml/pugixml XML/XMLFileHandlers XML/XMLFileValidation \
  XML/Pugi/PFileXMLProcessor XML/Pugi/PFilterXMLProcessor

# --- os: pbxproj "os" target (mac/ plus unix/cleanup, unix/run; no PWYubi) -
OS_SRC := mac/debug mac/dir mac/env mac/file mac/KeySend mac/logit \
  mac/macsendstring mac/media mac/mem mac/pws_str mac/pws_time mac/rand \
  mac/registry mac/sleep mac/utf8conv mac/UUID unix/cleanup unix/run

# --- tests: coretest.cpp + *Test.cpp; MRUListTest.cpp truncated (see README)
TEST_SRC := $(filter-out MRUListTest.cpp,$(notdir $(wildcard $(UP)/src/test/*Test.cpp))) coretest.cpp
GTEST_LIB := $(HOMEBREW_PREFIX)/lib/libgtest.a

# Per-configuration object and library locations.
objdir = $(BUILD)/$(1)/obj
libdir = $(BUILD)/$(1)/lib
core_objs = $(addprefix $(call objdir,$(1))/core/,$(addsuffix .o,$(CORE_SRC))) $(call objdir,$(1))/gen/core_st.o
os_objs   = $(addprefix $(call objdir,$(1))/os/,$(addsuffix .o,$(OS_SRC)))

CORETEST   := $(TESTDIR)/coretest
ORACLE_BIN := $(BINDIR)/pwsoracle
TEST_OBJ   := $(addprefix $(call objdir,debug)/test/,$(TEST_SRC:.cpp=.o)) $(call objdir,debug)/gen/MRUListTest_core.o
ORACLE_OBJ := $(call objdir,release)/oracle/pwsoracle.o

.PHONY: all libs test test-release selftest clean check-upstream
all: check-upstream libs $(CORETEST) $(ORACLE_BIN)
libs: $(call libdir,debug)/libcore.a $(call libdir,debug)/libos.a \
      $(call libdir,release)/libcore.a $(call libdir,release)/libos.a

check-upstream:
	@test -f "$(UP)/src/core/PWScore.cpp" || { echo "UPSTREAM not found: $(UP) (set UPSTREAM=...)"; exit 1; }

# --- generated sources ------------------------------------------------------
# rc2cpp.pl writes next to its input, so run it on a copy in build/gen.
$(GEN)/core.rc2: $(UP)/src/core/core.rc2
	@mkdir -p $(GEN)
	cp $< $@
# One rule producing both files (recipe on the .h) so parallel make runs it once.
$(GEN)/core_st.h: $(GEN)/core.rc2
	cd $(GEN) && $(PERL) $(UP)/Misc/rc2cpp.pl core.rc2
	@touch $(GEN)/core_st.cpp $(GEN)/core_st.h
$(GEN)/core_st.cpp: $(GEN)/core_st.h

# Same template and inputs as Makefile.macos's version-h target. mkversion.pl
# runs `git describe` if ./.git or ../../../.git exists relative to its cwd,
# so run it from / (all paths are absolute) to keep VCS_VERSION = "local" and
# never touch any surrounding repo.
$(GEN)/version.h: $(UP)/version.wx $(UP)/src/ui/wxWidgets/version.in
	@mkdir -p $(GEN)
	@set -e; MAJ=$$(sed -n 's/^VER_MAJOR *= *//p' $(UP)/version.wx); \
	 MIN=$$(sed -n 's/^VER_MINOR *= *//p' $(UP)/version.wx); \
	 REV=$$(sed -n 's/^VER_REV *= *//p' $(UP)/version.wx); \
	 cd / && $(PERL) $(UP)/Misc/mkversion.pl MAJOR=$$MAJ MINOR=$$MIN REV=$$REV SPECIAL=macOS \
	   $(UP)/src/ui/wxWidgets/version.in $(GEN)/version.h

# Only the first TEST_F (MRUListTest.MRUList) is wx-free; the RecentDBTest
# block after `#ifndef WIN32` needs ui/wxWidgets/RecentDbList.h.
$(GEN)/MRUListTest_core.cpp: $(UP)/src/test/MRUListTest.cpp
	@mkdir -p $(GEN)
	sed '/^#ifndef WIN32/,$$d' $< > $@

GENERATED := $(GEN)/core_st.h $(GEN)/version.h

# --- compile rules (one set per configuration) -------------------------------
define CONFIG_RULES
$(call objdir,$(1))/core/%.o: $(UP)/src/core/%.cpp $(GENERATED)
	@mkdir -p $$(dir $$@)
	$(CXX) $(2) $(BASE_CXXFLAGS) -c $$< -o $$@
$(call objdir,$(1))/os/%.o: $(UP)/src/os/%.cpp $(GENERATED)
	@mkdir -p $$(dir $$@)
	$(CXX) $(2) $(BASE_CXXFLAGS) -c $$< -o $$@
$(call objdir,$(1))/gen/%.o: $(GEN)/%.cpp $(GENERATED)
	@mkdir -p $$(dir $$@)
	$(CXX) $(2) $(BASE_CXXFLAGS) $(BREW_INC) -c $$< -o $$@
$(call objdir,$(1))/test/%.o: $(UP)/src/test/%.cpp $(GENERATED)
	@mkdir -p $$(dir $$@)
	$(CXX) $(2) $(BASE_CXXFLAGS) $(BREW_INC) -c $$< -o $$@
$(call objdir,$(1))/oracle/%.o: $(ORACLE)/src/%.cpp $(GENERATED)
	@mkdir -p $$(dir $$@)
	$(CXX) $(2) $(BASE_CXXFLAGS) $(BREW_INC) -c $$< -o $$@
$(call libdir,$(1))/libcore.a: $(call core_objs,$(1))
	@mkdir -p $$(dir $$@)
	rm -f $$@; ar rcs $$@ $$^
$(call libdir,$(1))/libos.a: $(call os_objs,$(1))
	@mkdir -p $$(dir $$@)
	rm -f $$@; ar rcs $$@ $$^
endef
$(eval $(call CONFIG_RULES,debug,$(DEBUG_FLAGS)))
$(eval $(call CONFIG_RULES,release,$(RELEASE_FLAGS)))

# --- upstream tests (debug config) -------------------------------------------
$(CORETEST): $(TEST_OBJ) $(call libdir,debug)/libcore.a $(call libdir,debug)/libos.a
	@mkdir -p $(TESTDIR)
	$(CXX) $(TEST_OBJ) -L$(call libdir,debug) -lcore -los $(GTEST_LIB) $(FRAMEWORKS) -o $@
	cp $(UP)/xml/pwsafe_filter.xsd $(UP)/xml/pwsafe.xsd $(TESTDIR)/

# Tests write V3test.psafe3 etc. into cwd and read data/ relative to cwd, and
# ImportXmlTest looks for data/../../../xml/pwsafe.xsd (the source-tree
# layout). So mirror that layout in a fresh scratch dir: run/src/test is cwd,
# run/xml holds the schemas. HOME and PWS_PREFSDIR are private so nothing
# touches ~/.pwsafe.
TESTCWD := $(RUNDIR)/src/test
define RUN_SUITE
	rm -rf $(RUNDIR); mkdir -p $(TESTCWD) $(RUNDIR)/xml $(RUNDIR)/home $(RUNDIR)/prefs
	cp -R $(UP)/src/test/data $(TESTCWD)/data
	cp $(UP)/xml/pwsafe.xsd $(UP)/xml/pwsafe_filter.xsd $(RUNDIR)/xml/
	cd $(TESTCWD) && HOME=$(RUNDIR)/home PWS_PREFSDIR=$(RUNDIR)/prefs LANG=en_GB.UTF-8 LC_ALL=en_GB.UTF-8 \
	  $(1) $(2)
endef
test: $(CORETEST)
	$(call RUN_SUITE,$(CORETEST),$(GTEST_ARGS))

# Same suite against the release libs the oracle uses (death tests need
# asserts, so they are filtered out).
CORETEST_REL := $(TESTDIR)/coretest-release
TEST_OBJ_REL := $(addprefix $(call objdir,release)/test/,$(TEST_SRC:.cpp=.o)) $(call objdir,release)/gen/MRUListTest_core.o
$(CORETEST_REL): $(TEST_OBJ_REL) $(call libdir,release)/libcore.a $(call libdir,release)/libos.a
	@mkdir -p $(TESTDIR)
	$(CXX) $(TEST_OBJ_REL) -L$(call libdir,release) -lcore -los $(GTEST_LIB) $(FRAMEWORKS) -o $@
	cp $(UP)/xml/pwsafe_filter.xsd $(UP)/xml/pwsafe.xsd $(TESTDIR)/
test-release: $(CORETEST_REL)
	$(call RUN_SUITE,$(CORETEST_REL),--gtest_filter=-*DeathTest* $(GTEST_ARGS))

# --- oracle (release config) --------------------------------------------------
$(ORACLE_BIN): $(ORACLE_OBJ) $(call libdir,release)/libcore.a $(call libdir,release)/libos.a
	@mkdir -p $(BINDIR)
	$(CXX) $(ORACLE_OBJ) -L$(call libdir,release) -lcore -los $(FRAMEWORKS) -o $@

selftest: $(ORACLE_BIN)
	$(ORACLE)/selftest/run.sh

clean:
	rm -rf $(BUILD) $(BINDIR)
