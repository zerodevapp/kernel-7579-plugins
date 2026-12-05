methods {
    function verify(bytes32, bytes32, bytes) external returns (bool) envfree;
}

rule wrongSignatureLengthReturnsFalse(bytes32 key, bytes32 digest, bytes signature) {
    require signature.length != 7740;
    bool valid = verify@withrevert(key, digest, signature);
    assert !lastReverted && !valid;
}

rule oversizedSignatureCanReachLengthGuard(bytes32 key, bytes32 digest, bytes signature) {
    require signature.length > 7740;
    bool valid = verify@withrevert(key, digest, signature);
    satisfy !lastReverted && !valid;
}
