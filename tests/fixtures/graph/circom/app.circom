pragma circom 2.0.0;

include "lib/poseidon.circom";

template Mux(n) {
    signal input sel;
    signal input a;
    signal input b;
    signal output out;
    var x = sel * a;
    out <== x + b;
    if (n > 1) {
        out <== helper(out);
    }
}

function helper(x) {
    var y = x * 2;
    return y;
}

component main = Mux(2);
