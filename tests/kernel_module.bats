#!/usr/bin/env bats

INPUT_SIZE=$((4096 * 3))

INPUT_META='\x00\x03\x00\x00\x00\x00\x00\x00''\x00\x00\x00\x00\x00\x00\x00\x00'

setup() {
    # get the containing directory of this file
    DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")" > /dev/null 2>&1 && pwd)"
    VENDOR="$(lscpu | grep Vendor | awk '{print $3}')"
    ARCH="$(lscpu | grep Architecture | awk '{print $2}')"

    # directory for the temporary files of the test
    TEST_DIR=$(mktemp -d)

    # tests must not depend on the state left behind by earlier users of the module
    set_default_config
}

teardown() {
    rm -rf "$TEST_DIR"
}

function x86_only() {
    if [ "$ARCH" != "x86_64" ]; then
        skip "x86-only test"
    fi
}

function arm_only() {
    if [ "$ARCH" != "aarch64" ]; then
        skip "ARM-only test"
    fi
}

hex2bin32() {
    local v=$1
    printf "\\\x%02x" $((v & 255)) $((v >> 8 & 255)) $((v >> 16 & 255)) $((v >> 24 & 255))
}

function load_input() {
    local create_only=$1
    local nruns=$2
    local dest_file=$3
    local header="\x01\x00\x00\x00\x00\x00\x00\x00$(hex2bin32 $nruns)\x00\x00\x00\x00"

    printf $header > $dest_file
    printf $INPUT_META >> $dest_file
    printf '%0.s\x00' $(seq 1 $INPUT_SIZE) >> $dest_file

    if [ $create_only = false ]; then
        cat $dest_file > /sys/rvzr_executor/inputs
        rm $dest_file
    fi
}

function load_test_case() {
    local create_only=$1
    local asm_file=$2
    local dest_file=$3

    if [ $ARCH == "x86_64" ]; then
        ${DIR}/scripts/create_rcbf_file.py $asm_file $dest_file x86
    else
        ${DIR}/scripts/create_rcbf_file.py $asm_file $dest_file arm64
    fi

    if [ $create_only = false ]; then
        cat $dest_file > /sys/rvzr_executor/test_case
        rm $dest_file
    fi
}

function set_default_config() {
    echo "P+P" > /sys/rvzr_executor/measurement_mode
    echo "0" > /sys/rvzr_executor/enable_dbg_gpr_mode
    echo "1" > /sys/rvzr_executor/enable_ssbp_patch
    echo "0" > /sys/rvzr_executor/enable_prefetcher
}

@test "Executor: Loading a test case" {
    printf "nop\n" > $TEST_DIR/tmp.asm
    load_test_case true $TEST_DIR/tmp.asm $TEST_DIR/tmp.o

    run bash -c "cat $TEST_DIR/tmp.o > /sys/rvzr_executor/test_case"
    [ "$status" -eq 0 ]

    load_input true 1 $TEST_DIR/tmp.bin
    run bash -c "cat $TEST_DIR/tmp.bin > /sys/rvzr_executor/inputs"
    [ "$status" -eq 0 ]

    run cat /sys/rvzr_executor/inputs
    [ "$status" -eq 0 ]
    echo "Output: $output"
    [[ "$output" -eq "1" ]]
}

@test "Executor: Tracing" {
    run taskset -c 0 cat /sys/rvzr_executor/trace
    [ "$status" -eq 0 ]
}

@test "Executor: Printing base addresses" {
    run cat /sys/rvzr_executor/print_data_base
    echo "Output: $output"
    [[ "$output" != "0" ]]
    run cat /sys/rvzr_executor/print_code_base
    echo "Output: $output"
    [[ "$output" != "0" ]]
}

@test "Executor: Controlling warmups" {
    echo "50" > /sys/rvzr_executor/warmups
    run cat /sys/rvzr_executor/warmups
    [[ "$output" -eq "50" ]]
}

@test "Executor: Controlling patches" {
    tmpasm=$TEST_DIR/tmp.asm
    tmpbin=$TEST_DIR/tmp.o
    tmpinput=$TEST_DIR/tmp.bin
    echo "nop" > $tmpasm
    load_test_case false $tmpasm $tmpbin
    load_input false 1 $tmpinput

    run bash -c 'echo "1" > /sys/rvzr_executor/enable_ssbp_patch'
    [ "$status" -eq 0 ]
    run taskset -c 0 cat /sys/rvzr_executor/trace
    [ "$status" -eq 0 ]

    run bash -c 'echo "0" > /sys/rvzr_executor/enable_ssbp_patch'
    [ "$status" -eq 0 ]
    run taskset -c 0 cat /sys/rvzr_executor/trace
    [ "$status" -eq 0 ]

    run bash -c 'echo "1" > /sys/rvzr_executor/enable_prefetcher'
    [ "$status" -eq 0 ]
    run taskset -c 0 cat /sys/rvzr_executor/trace
    [ "$status" -eq 0 ]

    run bash -c 'echo "0" > /sys/rvzr_executor/enable_prefetcher'
    [ "$status" -eq 0 ]
    run taskset -c 0 cat /sys/rvzr_executor/trace
    [ "$status" -eq 0 ]
}

@test "Executor: Hardware tracing with GPR" {
    echo "1" > /sys/rvzr_executor/enable_dbg_gpr_mode

    tmpasm=$TEST_DIR/tmp.asm
    tmpbin=$TEST_DIR/tmp.o
    tmpinput=$TEST_DIR/tmp.bin

    if [ $ARCH == "x86_64" ]; then
        echo "mov \$1, %rax; mov \$2, %rbx; mov \$3, %rcx; mov \$4, %rdx; mov \$5, %rsi; mov \$6, %rdi;" > $tmpasm
    else
        echo "mov x0, 1; mov x1, 2; mov x2, 3; mov x3, 4; mov x4, 5; mov x5, 6;" > $tmpasm
    fi

    load_test_case false $tmpasm $tmpbin
    load_input false 1 $tmpinput

    run taskset -c 0 cat /sys/rvzr_executor/trace
    echo "Output: $output"
    [[ "$output" == *"1,2,3,4,5,6"* ]]
}

@test "Executor: Hardware tracing with P+P" {
    x86_only
    echo "P+P" > /sys/rvzr_executor/measurement_mode

    tmpasm=$TEST_DIR/tmp.asm
    tmpbin=$TEST_DIR/tmp.o
    tmpinput=$TEST_DIR/tmp.bin
    echo "nop" > $tmpasm
    load_test_case false $tmpasm $tmpbin
    load_input false 1 $tmpinput

    run taskset -c 0 cat /sys/rvzr_executor/trace
    echo "Output: $output"
    [[ "$output" == *"9223372036854775808,"* ]]

    echo "movq %r14, %rax; add \$512, %rax; movq (%rax), %rax" > $tmpasm
    load_test_case false $tmpasm $tmpbin
    load_input false 1 $tmpinput

    run taskset -c 0 cat /sys/rvzr_executor/trace
    echo "Output: $output"
    [[ "$output" == *"9259400833873739776,"* ]]
}

@test "Executor: Hardware tracing with F+R" {
    x86_only
    echo "F+R" > /sys/rvzr_executor/measurement_mode

    tmpasm=$TEST_DIR/tmp.asm
    tmpbin=$TEST_DIR/tmp.o
    tmpinput=$TEST_DIR/tmp.bin
    echo "nop" > $tmpasm
    load_test_case false $tmpasm $tmpbin
    load_input false 1 $tmpinput

    run taskset -c 0 cat /sys/rvzr_executor/trace
    echo "Output: $output"
    [[ "$output" == *"9223372036854775808,"* ]]

    echo "movq %r14, %rax; add \$512, %rax; movq (%rax), %rax" > $tmpasm
    load_test_case false $tmpasm $tmpbin
    load_input false 1 $tmpinput

    run taskset -c 0 cat /sys/rvzr_executor/trace
    echo "Output: $output"
    [[ "$output" == *"9259400833873739776,"* ]]
}

@test "Executor: Hardware tracing with E+R" {
    x86_only
    echo "E+R" > /sys/rvzr_executor/measurement_mode

    tmpasm=$TEST_DIR/tmp.asm
    tmpbin=$TEST_DIR/tmp.o
    tmpinput=$TEST_DIR/tmp.bin
    echo "nop" > $tmpasm
    load_test_case false $tmpasm $tmpbin
    load_input false 1 $tmpinput

    run taskset -c 0 cat /sys/rvzr_executor/trace
    echo "Output: $output"
    [[ "$output" == *"9223372036854775808,"* ]]

    echo "movq %r14, %rax; add \$512, %rax; movq (%rax), %rax" > $tmpasm
    load_test_case false $tmpasm $tmpbin
    load_input false 1 $tmpinput

    run taskset -c 0 cat /sys/rvzr_executor/trace
    echo "Output: $output"
    [[ "$output" == *"9259400833873739776,"* ]]
}

@test "Executor: Hardware tracing with RP+P" {
    arm_only
    echo "RP+P" > /sys/rvzr_executor/measurement_mode

    tmpasm=$TEST_DIR/tmp.asm
    tmpbin=$TEST_DIR/tmp.o
    tmpinput=$TEST_DIR/tmp.bin

    # on big.LITTLE systems, the first and the last CPU typically have different L1D geometries
    online_cpus=$(cat /sys/devices/system/cpu/online)
    first_cpu=${online_cpus%%[-,]*}
    last_cpu=${online_cpus##*[-,]}

    echo "nop" > $tmpasm
    load_test_case true $tmpasm $tmpbin

    for cpu in $first_cpu $last_cpu; do
        run taskset -c $cpu bash -c "cat $tmpbin > /sys/rvzr_executor/test_case"
        [ "$status" -eq 0 ]
        load_input false 1 $tmpinput
        run taskset -c $cpu cat /sys/rvzr_executor/trace
        echo "CPU $cpu: $output"
        [[ "$output" == *"9223372036854775808,"* ]]
    done

    echo "add x0, x20, #512; ldr x0, [x0]" > $tmpasm
    load_test_case true $tmpasm $tmpbin

    for cpu in $first_cpu $last_cpu; do
        run taskset -c $cpu bash -c "cat $tmpbin > /sys/rvzr_executor/test_case"
        [ "$status" -eq 0 ]
        load_input false 1 $tmpinput
        run taskset -c $cpu cat /sys/rvzr_executor/trace
        echo "CPU $cpu: $output"
        [[ "$output" == *"9259400833873739776,"* ]]
    done
}

@test "Executor: Hardware tracing with TSC" {
    echo "TSC" > /sys/rvzr_executor/measurement_mode

    tmpasm=$TEST_DIR/tmp.asm
    tmpbin=$TEST_DIR/tmp.o
    tmpinput=$TEST_DIR/tmp.bin

    if [ $ARCH == "x86_64" ]; then
        delay="mov \$1000, %rax; 1: dec %rax; jnz 1b"
    else
        delay="mov x0, #1000; 1: subs x0, x0, #1; b.ne 1b"
    fi

    # the trace is the execution time in cycles, with the upper bit marking a valid measurement
    cycles=()
    for tc in "nop" "$delay"; do
        echo "$tc" > $tmpasm
        load_test_case false $tmpasm $tmpbin
        load_input false 1 $tmpinput

        run taskset -c 0 cat /sys/rvzr_executor/trace
        echo "Output ($tc): $output"
        [ "$status" -eq 0 ]
        trace=$(echo "$output" | awk -F, '/,/{print $1; exit}')
        [ "$(((trace >> 63) & 1))" -eq 1 ]
        cycles+=("$((trace & 0x7fffffffffffffff))")
    done

    # the loop takes at least a cycle per iteration, but the counter may tick several times
    # slower than the core clock (x86 TSC under turbo). A counter with a coarser unit reads
    # far below the lower bound, and a wrapped or stale reading far above the upper one
    difference=$((cycles[1] - cycles[0]))
    echo "Difference: $difference"
    [ "$difference" -ge 100 ]
    [ "$difference" -le 100000 ]
}

@test "Executor: Noise Level" {
    x86_only

    # execute one dummy run to set Executor into the default config and to load the test case
    nruns=1000
    threshold=900

    tmpasm=$TEST_DIR/tmp.asm
    tmpbin=$TEST_DIR/tmp.o
    tmpinput=$TEST_DIR/tmp.bin
    tmpresult=$TEST_DIR/tmp.txt

    echo "movq (%r14), %rax" > $tmpasm
    load_test_case true "$tmpasm" "$tmpbin"

    printf "\x01\x00\x00\x00\x00\x00\x00\x00$(hex2bin32 $nruns)\x00\x00\x00\x00" > /sys/rvzr_executor/inputs
    printf $INPUT_META >> /sys/rvzr_executor/inputs
    dd if=/dev/zero of="$tmpinput" bs=$INPUT_SIZE count=$nruns status=none
    cat $tmpinput > /sys/rvzr_executor/inputs

    run cat /sys/rvzr_executor/inputs
    [[ "$output" -eq "1" ]]

    for mode in "P+P" "F+R" "E+R"; do
        # echo $mode
        echo $mode > /sys/rvzr_executor/measurement_mode
        cat "$tmpbin" > /sys/rvzr_executor/test_case

        echo "" > $tmpresult

        # START=$(date +%s.%N)
        while true; do
            run taskset -c 0 cat /sys/rvzr_executor/trace
            [ "$status" -eq 0 ]
            echo "$output" >> $tmpresult
            if [[ "$output" == *"done"* ]]; then
                break
            fi
        done
        # END=$(date +%s.%N)
        # echo "$END - $START" | bc

        # cat $tmpresult | awk -F, '/,/{print $1}' | sort | uniq -c | sort -r -b -n
        run bash -c "cat $tmpresult | awk -F, '/,/{print \$1}' | sort | uniq -c | sort -r -b -n | awk '//{print \$1}' | head -n1"
        echo "$mode: $output"
        [ $output -ge $threshold ]
    done
}

@test "Executor: Noisy stores" {
    x86_only

    # execute one dummy run to set Executor into the default config and to load the test case
    nruns=1000
    threshold=900

    tmpasm=$TEST_DIR/tmp.asm
    tmpbin=$TEST_DIR/tmp.o
    tmpinput=$TEST_DIR/tmp.bin
    tmpresult=$TEST_DIR/tmp.txt

    echo "movq %r14, %rax; add \$512, %rax; movq \$128, (%rax)" > $tmpasm
    load_test_case true $tmpasm $tmpbin

    printf "\x01\x00\x00\x00\x00\x00\x00\x00$(hex2bin32 $nruns)\x00\x00\x00\x00" > /sys/rvzr_executor/inputs
    printf $INPUT_META >> /sys/rvzr_executor/inputs
    dd if=/dev/zero of="$tmpinput" bs=$INPUT_SIZE count=$nruns status=none
    cat $tmpinput > /sys/rvzr_executor/inputs

    mode="P+P"
    echo $mode > /sys/rvzr_executor/measurement_mode
    cat $tmpbin > /sys/rvzr_executor/test_case

    run cat /sys/rvzr_executor/inputs
    [[ "$output" -eq "1" ]]

    echo "" > $tmpresult

    while true; do
        run taskset -c 0 cat /sys/rvzr_executor/trace
        [ "$status" -eq 0 ]
        echo "$output" >> $tmpresult
        if [[ "$output" == *"done"* ]]; then
            break
        fi
    done

    run bash -c "cat $tmpresult | awk -F, '/,/{print \$1}' | sort | uniq -c | sort -r | awk '//{print \$1}' | head -n1"
    echo "$mode: $output"
    [ $output -ge $threshold ]

}
