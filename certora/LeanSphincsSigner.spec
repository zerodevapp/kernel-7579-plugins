methods {
    function keyOf(address, bytes4) external returns (bytes32, bool) envfree;
    function isInitialized(address) external returns (bool) envfree;
    function replaceKey(bytes4, bytes32, bytes32) external;
    function _.verify(bytes32, bytes32, bytes) external => NONDET;
}

// The sum of deltas of the actual installed bits, starting from empty storage.
// Each bit contributes 0 or 1 after any number of successful transactions.
ghost mapping(address => mathint) installedSlots {
    init_state axiom forall address a. installedSlots[a] == 0;
}

hook Sstore _keys[KEY address account][KEY bytes4 permission].installed bool installed (bool previous) {
    installedSlots[account] = installedSlots[account] + (installed ? 1 : 0) - (previous ? 1 : 0);
}

invariant installedCountMatchesSlots(address account)
    to_mathint(currentContract._installedCount[account]) == installedSlots[account];

rule callsCannotChangeAnotherAccount(method f, address account, bytes4 permission) {
    env e;
    calldataarg args;
    require account != e.msg.sender;

    bytes32 oldKey;
    bool oldInstalled;
    oldKey, oldInstalled = keyOf(account, permission);
    bool oldInitialized = isInitialized(account);
    f@withrevert(e, args);
    bytes32 newKey;
    bool newInstalled;
    newKey, newInstalled = keyOf(account, permission);
    assert oldKey == newKey && oldInstalled == newInstalled;
    assert oldInitialized == isInitialized(account);
}

rule replacingKeyCannotChangeAnotherPermission(bytes4 permission, bytes4 other, bytes32 expected, bytes32 replacement) {
    env e;
    require permission != other;
    bytes32 oldKey;
    bool oldInstalled;
    oldKey, oldInstalled = keyOf(e.msg.sender, other);
    replaceKey@withrevert(e, permission, expected, replacement);
    bytes32 newKey;
    bool newInstalled;
    newKey, newInstalled = keyOf(e.msg.sender, other);
    assert oldKey == newKey && oldInstalled == newInstalled;
}
