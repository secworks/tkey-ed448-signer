CC = clang
HOST_CC ?= cc
OBJCOPY ?= llvm-objcopy
QEMU ?= qemu-system-riscv32
GO ?= go
LIBDIR ?= .deps/tkey-libs
-include config.mk

DECAF := vendor/libdecaf
DECAF_SRC := $(addprefix $(DECAF)/src/,decaf.c scalar.c eddsa.c decaf_tables.c \
  f_arithmetic.c f_impl.c f_generic.c shake.c utils.c)
DECAF_INCLUDE := -I$(DECAF)/include -I$(DECAF)/src
CRYPTO_SRC := $(DECAF_SRC) signer/ed448_seed.c
CRYPTO_OBJ := $(CRYPTO_SRC:%.c=build/%.o)
APP_OBJ := $(CRYPTO_OBJ) build/signer/main.o build/signer/app_proto.o build/signer/rv32_runtime.o
TARGET := --target=riscv32-unknown-none-elf -march=rv32iczmmul_zicsr -mabi=ilp32 -mcmodel=medany -mno-relax
RVFLAGS := $(TARGET) -std=c99 -Oz -g -ffreestanding -fno-strict-aliasing \
  -ffunction-sections -fdata-sections -fstack-usage -MMD -MP $(DECAF_INCLUDE)
LINK := $(CC) $(TARGET) -fuse-ld=lld -nostdlib -Wl,--gc-sections
SDK := $(LIBDIR)/libcrt0.a $(LIBDIR)/libcommon.a $(LIBDIR)/libmonocypher.a

.PHONY: all clean test test-rv32 hardware-client test-interop measure
all: build/tkey-ed448-signer.bin build/tkey-ed448-signer.bin.sha512

$(CRYPTO_OBJ): RVFLAGS += -Isigner/compat -include signer/compat/port.h
build/signer/main.o build/signer/main-measure.o build/signer/app_proto.o build/signer/app_proto-measure.o: RVFLAGS += -I$(LIBDIR)/include -I$(LIBDIR) -Isigner/compat

build/%.o: %.c
	@mkdir -p $(@D)
	$(CC) $(RVFLAGS) -c $< -o $@

build/tkey-ed448-signer.elf: $(APP_OBJ) signer/app.lds $(SDK)
	$(LINK) -T signer/app.lds -Wl,-Map,$(@:.elf=.map) $(APP_OBJ) $(SDK) -o $@

measure: build/tkey-ed448-signer-measure.bin

build/signer/main-measure.o: signer/main.c
	@mkdir -p $(@D)
	$(CC) $(RVFLAGS) -DTKEY_ED448_MEASURE -c $< -o $@

build/signer/app_proto-measure.o: signer/app_proto.c
	@mkdir -p $(@D)
	$(CC) $(RVFLAGS) -DTKEY_ED448_MEASURE -c $< -o $@

MEASURE_OBJ := $(filter-out build/signer/main.o build/signer/app_proto.o,$(APP_OBJ)) \
  build/signer/main-measure.o build/signer/app_proto-measure.o
build/tkey-ed448-signer-measure.elf: $(MEASURE_OBJ) signer/app.lds $(SDK)
	$(LINK) -T signer/app.lds -Wl,-Map,$(@:.elf=.map) $(MEASURE_OBJ) $(SDK) -o $@

build/%.bin: build/%.elf
	$(OBJCOPY) -O binary $< $@

build/%.bin.sha512: build/%.bin
	shasum -a 512 $< > $@

build/crypto-test: tests/crypto_test.c tests/vectors.h $(CRYPTO_SRC)
	@mkdir -p $(@D)
	$(HOST_CC) -std=c99 -O2 $(DECAF_INCLUDE) -Isigner $(filter %.c,$^) -o $@

test: build/crypto-test
	./build/crypto-test

build/tests/crypto_test.o: RVFLAGS += -Isigner -Isigner/compat -include signer/compat/port.h -DTKEY_RV32_TEST
build/tests/start.o: tests/start.S
	@mkdir -p $(@D)
	$(CC) $(TARGET) -c $< -o $@

build/crypto-test-rv32.elf: build/tests/start.o build/tests/crypto_test.o build/tests/runtime.o build/signer/rv32_runtime.o $(CRYPTO_OBJ)
	$(LINK) -Wl,-Ttext=0x80000000 -Wl,-Map,$(@:.elf=.map) $^ -o $@

test-rv32: build/crypto-test-rv32.elf
	$(QEMU) -machine virt -cpu rv32,m=false,zmmul=true -icount shift=0,align=off,sleep=off \
	  -bios none -display none -serial stdio -monitor none -kernel $<

test-interop: test
	OPENSSL="$(OPENSSL)" python3 tests/interop.py ./build/crypto-test

hardware-client:
	@mkdir -p build
	cd client && $(GO) build -o ../build/tkey-ed448-sign .

clean:
	rm -rf build

-include $(sort $(APP_OBJ:.o=.d)) build/signer/main-measure.d build/signer/app_proto-measure.d build/tests/crypto_test.d build/tests/runtime.d
