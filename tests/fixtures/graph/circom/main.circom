pragma circom 2.1.8;
include "bits.circom";

// Pure functions and templates share the graph's declaration model.
function twice(x) {
    return x + x;
}

template Witness(N) {
    signal input values[N];
    signal output result;
    component check = Check(N);

    for (var i = 0; i < N; i++) {
        result <-- twice(values[i] + /* exact argument text */ 0) + check.out;
    }
    if (N > 0) {
        result <== result;
    }
    result === values[0];
}

component main = Witness(2);
