object "LeanSphincsSigner" {
    code {
        mstore(64, 128)
        if callvalue() {
            revert(0, 0)
        }
        function mappingSlot(baseSlot, key) -> slot {
            mstore(0, key)
            mstore(32, baseSlot)
            slot := keccak256(0, 64)
        }
        function __verity_param_dynamic_head_word_calldata_checked(data_offset, word_offset) -> word {
            let __head_word_pos := add(data_offset, mul(word_offset, 32))
            if gt(__head_word_pos, sub(calldatasize(), 32)) {
                revert(0, 0)
            }
            word := calldataload(__head_word_pos)
        }
        function __verity_param_dynamic_head_word_memory_checked(data_offset, word_offset) -> word {
            let __head_word_pos := add(data_offset, mul(word_offset, 32))
            word := mload(__head_word_pos)
        }
        function __verity_param_dynamic_member_length_calldata_checked(data_offset, word_offset) -> word {
            let __member_rel_offset := calldataload(add(data_offset, mul(word_offset, 32)))
            let __member_data_pos := add(data_offset, __member_rel_offset)
            if gt(__member_data_pos, sub(calldatasize(), 32)) {
                revert(0, 0)
            }
            word := calldataload(__member_data_pos)
        }
        function __verity_param_dynamic_member_length_memory_checked(data_offset, word_offset) -> word {
            let __member_rel_offset := mload(add(data_offset, mul(word_offset, 32)))
            let __member_data_pos := add(data_offset, __member_rel_offset)
            word := mload(__member_data_pos)
        }
        function __verity_param_dynamic_member_data_offset_calldata_checked(data_offset, word_offset) -> word {
            let __member_rel_offset := calldataload(add(data_offset, mul(word_offset, 32)))
            let __member_data_pos := add(data_offset, __member_rel_offset)
            if gt(__member_data_pos, sub(calldatasize(), 32)) {
                revert(0, 0)
            }
            word := add(__member_data_pos, 32)
        }
        function __verity_param_dynamic_member_data_offset_memory_checked(data_offset, word_offset) -> word {
            let __member_rel_offset := mload(add(data_offset, mul(word_offset, 32)))
            let __member_data_pos := add(data_offset, __member_rel_offset)
            word := add(__member_data_pos, 32)
        }
        function __verity_param_dynamic_member_element_calldata_checked(data_offset, word_offset, inner_index) -> word {
            let __member_rel_offset := calldataload(add(data_offset, mul(word_offset, 32)))
            let __member_data_pos := add(data_offset, __member_rel_offset)
            let __member_length := calldataload(__member_data_pos)
            if iszero(lt(inner_index, __member_length)) {
                revert(0, 0)
            }
            let __word_pos := add(__member_data_pos, add(32, mul(inner_index, 32)))
            if gt(__word_pos, sub(calldatasize(), 32)) {
                revert(0, 0)
            }
            word := calldataload(__word_pos)
        }
        function __verity_param_dynamic_member_element_memory_checked(data_offset, word_offset, inner_index) -> word {
            let __member_rel_offset := mload(add(data_offset, mul(word_offset, 32)))
            let __member_data_pos := add(data_offset, __member_rel_offset)
            let __member_length := mload(__member_data_pos)
            if iszero(lt(inner_index, __member_length)) {
                revert(0, 0)
            }
            let __word_pos := add(__member_data_pos, add(32, mul(inner_index, 32)))
            word := mload(__word_pos)
        }
        function internal_internal_VERIFIER() -> __ret0 {
            __ret0 := loadimmutable("verifierAddr")
            leave
        }
        function internal_internal_AGGREGATOR() -> __ret0 {
            __ret0 := loadimmutable("aggregatorAddr")
            leave
        }
        function internal_internal_onInstall(data_data_offset, data_length) {
            if iszero(eq(data_length, 36)) {
                {
                    let __err_ptr := mload(64)
                    mstore(add(__err_ptr, 0), 0x496e76616c69644b657944617461282900000000000000000000000000000000)
                    let __err_hash := keccak256(__err_ptr, 16)
                    let __err_selector := shl(224, shr(224, __err_hash))
                    mstore(0, __err_selector)
                    let __err_tail := 0
                    revert(0, add(4, __err_tail))
                }
            }
            let sender := caller()
            let base := mload(64)
            calldatacopy(base, data_data_offset, data_length)
            let permission := shl(224, shr(224, mload(base)))
            let key := mload(add(base, 4))
            let flag := sload(mappingSlot(mappingSlot(1, sender), permission))
            if iszero(eq(flag, 0)) {
                {
                    let __err_ptr := mload(64)
                    mstore(add(__err_ptr, 0), 0x4b6579416c7265616479496e7374616c6c656428290000000000000000000000)
                    let __err_hash := keccak256(__err_ptr, 21)
                    let __err_selector := shl(224, shr(224, __err_hash))
                    mstore(0, __err_selector)
                    let __err_tail := 0
                    revert(0, add(4, __err_tail))
                }
            }
            sstore(mappingSlot(mappingSlot(0, sender), permission), key)
            sstore(mappingSlot(mappingSlot(1, sender), permission), 1)
            let count := sload(mappingSlot(2, sender))
            sstore(mappingSlot(2, sender), add(count, 1))
            {
                let __evt_ptr := mload(64)
                mstore(add(__evt_ptr, 0), 0x4b6579496e7374616c6c656428616464726573732c6279746573342c62797465)
                mstore(add(__evt_ptr, 32), 0x7333322900000000000000000000000000000000000000000000000000000000)
                let __evt_topic0 := keccak256(__evt_ptr, 36)
                mstore(add(__evt_ptr, 0), key)
                log3(__evt_ptr, 32, __evt_topic0, and(sender, 0xffffffffffffffffffffffffffffffffffffffff), and(permission, 115792089210356248756420345214020892766250353992003419616917011526809519390720))
            }
            leave
        }
        function internal_internal_onUninstall(data_data_offset, data_length) {
            if iszero(eq(data_length, 4)) {
                {
                    let __err_ptr := mload(64)
                    mstore(add(__err_ptr, 0), 0x496e76616c69644b657944617461282900000000000000000000000000000000)
                    let __err_hash := keccak256(__err_ptr, 16)
                    let __err_selector := shl(224, shr(224, __err_hash))
                    mstore(0, __err_selector)
                    let __err_tail := 0
                    revert(0, add(4, __err_tail))
                }
            }
            let sender := caller()
            let base := mload(64)
            calldatacopy(base, data_data_offset, data_length)
            let permission := shl(224, shr(224, mload(base)))
            let flag := sload(mappingSlot(mappingSlot(1, sender), permission))
            if iszero(iszero(eq(flag, 0))) {
                {
                    let __err_ptr := mload(64)
                    mstore(add(__err_ptr, 0), 0x556e65787065637465644b657928290000000000000000000000000000000000)
                    let __err_hash := keccak256(__err_ptr, 15)
                    let __err_selector := shl(224, shr(224, __err_hash))
                    mstore(0, __err_selector)
                    let __err_tail := 0
                    revert(0, add(4, __err_tail))
                }
            }
            let oldKey := sload(mappingSlot(mappingSlot(0, sender), permission))
            sstore(mappingSlot(mappingSlot(0, sender), permission), 0)
            sstore(mappingSlot(mappingSlot(1, sender), permission), 0)
            let count := sload(mappingSlot(2, sender))
            sstore(mappingSlot(2, sender), sub(count, 1))
            {
                let __evt_ptr := mload(64)
                mstore(add(__evt_ptr, 0), 0x4b657952656d6f76656428616464726573732c6279746573342c627974657333)
                mstore(add(__evt_ptr, 32), 0x3229000000000000000000000000000000000000000000000000000000000000)
                let __evt_topic0 := keccak256(__evt_ptr, 34)
                mstore(add(__evt_ptr, 0), oldKey)
                log3(__evt_ptr, 32, __evt_topic0, and(sender, 0xffffffffffffffffffffffffffffffffffffffff), and(permission, 115792089210356248756420345214020892766250353992003419616917011526809519390720))
            }
            leave
        }
        function internal_internal_replaceKey(permission, expected, replacement) {
            let sender := caller()
            let flag := sload(mappingSlot(mappingSlot(1, sender), permission))
            let key := sload(mappingSlot(mappingSlot(0, sender), permission))
            if iszero(and(iszero(iszero(iszero(eq(flag, 0)))), iszero(iszero(eq(key, expected))))) {
                {
                    let __err_ptr := mload(64)
                    mstore(add(__err_ptr, 0), 0x556e65787065637465644b657928290000000000000000000000000000000000)
                    let __err_hash := keccak256(__err_ptr, 15)
                    let __err_selector := shl(224, shr(224, __err_hash))
                    mstore(0, __err_selector)
                    let __err_tail := 0
                    revert(0, add(4, __err_tail))
                }
            }
            sstore(mappingSlot(mappingSlot(0, sender), permission), replacement)
            {
                let __evt_ptr := mload(64)
                mstore(add(__evt_ptr, 0), 0x4b65795265706c6163656428616464726573732c6279746573342c6279746573)
                mstore(add(__evt_ptr, 32), 0x33322c6279746573333229000000000000000000000000000000000000000000)
                let __evt_topic0 := keccak256(__evt_ptr, 43)
                mstore(add(__evt_ptr, 0), expected)
                mstore(add(__evt_ptr, 32), replacement)
                log3(__evt_ptr, 64, __evt_topic0, and(sender, 0xffffffffffffffffffffffffffffffffffffffff), and(permission, 115792089210356248756420345214020892766250353992003419616917011526809519390720))
            }
            leave
        }
        function internal_internal_keyOf(account, permission) -> __ret0, __ret1 {
            let key := sload(mappingSlot(mappingSlot(0, account), permission))
            let flag := sload(mappingSlot(mappingSlot(1, account), permission))
            __ret0 := key
            __ret1 := iszero(eq(flag, 0))
            leave
        }
        function internal_internal_isModuleType(moduleTypeId) -> __ret0 {
            __ret0 := eq(moduleTypeId, 6)
            leave
        }
        function internal_internal_isInitialized(account) -> __ret0 {
            let count := sload(mappingSlot(2, account))
            __ret0 := iszero(eq(count, 0))
            leave
        }
        function internal_internal_checkUserOpSignature(id, op_data_offset, userOpHash) -> __ret0 {
            let start := add(4, calldataload(36))
            if gt(calldataload(36), 18446744073709551615) {
                revert(0, 0)
            }
            if slt(sub(calldatasize(), start), 288) {
                revert(0, 0)
            }
            {
                let __ite_cond_47 := iszero(eq(shl(32, id), 0))
                if __ite_cond_47 {
                    __ret0 := 1
                    leave
                }
                if iszero(__ite_cond_47) {
                    let head := add(4, calldataload(36))
                    if iszero(eq(shr(160, calldataload(head)), 0)) {
                        revert(0, 0)
                    }
                    let sender := caller()
                    let flag := sload(mappingSlot(mappingSlot(1, sender), id))
                    let key := sload(mappingSlot(mappingSlot(0, sender), id))
                    let nonceMode := shr(248, __verity_param_dynamic_head_word_calldata_checked(op_data_offset, 1))
                    {
                        let __ite_cond_37 := or(iszero(iszero(iszero(eq(sender, and(__verity_param_dynamic_head_word_calldata_checked(op_data_offset, 0), 1461501637330902918203684832716283019655932542975))))), iszero(iszero(eq(flag, 0))))
                        if __ite_cond_37 {
                            __ret0 := 1
                            leave
                        }
                        if iszero(__ite_cond_37) {
                            let tail := add(4, calldataload(36))
                            let rel := calldataload(add(tail, 256))
                            {
                                let __ite_cond_1 := slt(rel, sub(sub(calldatasize(), tail), 31))
                                if __ite_cond_1 {
                                }
                                if iszero(__ite_cond_1) {
                                    revert(0, 0)
                                }
                            }
                            let length := calldataload(add(tail, rel))
                            if gt(length, 18446744073709551615) {
                                revert(0, 0)
                            }
                            if sgt(add(add(tail, rel), 32), sub(calldatasize(), length)) {
                                revert(0, 0)
                            }
                            let size := __verity_param_dynamic_member_length_calldata_checked(op_data_offset, 8)
                            {
                                let __ite_cond_24 := and(iszero(iszero(iszero(eq(size, 7776)))), iszero(iszero(iszero(eq(size, 36)))))
                                if __ite_cond_24 {
                                    __ret0 := 1
                                    leave
                                }
                                if iszero(__ite_cond_24) {
                                    let base := mload(64)
                                    calldatacopy(add(base, 160), __verity_param_dynamic_member_data_offset_calldata_checked(op_data_offset, 8), __verity_param_dynamic_member_length_calldata_checked(op_data_offset, 8))
                                    let tag := shr(224, mload(add(base, 160)))
                                    let publicKey := mload(add(base, 164))
                                    {
                                        let __ite_cond_17 := iszero(eq(publicKey, key))
                                        if __ite_cond_17 {
                                            __ret0 := 1
                                            leave
                                        }
                                        if iszero(__ite_cond_17) {
                                            {
                                                let __ite_cond_15 := and(iszero(iszero(eq(tag, 1275134208))), iszero(iszero(eq(size, 7776))))
                                                if __ite_cond_15 {
                                                    {
                                                        let __ite_cond_9 := and(iszero(iszero(iszero(eq(nonceMode, 0)))), iszero(iszero(iszero(eq(nonceMode, 8)))))
                                                        if __ite_cond_9 {
                                                            __ret0 := 1
                                                            leave
                                                        }
                                                        if iszero(__ite_cond_9) {
                                                            mstore(base, 99993298394366689173206767645226037985542688083758817845340853176246671090238)
                                                            mstore(add(base, 32), userOpHash)
                                                            let digest := keccak256(base, 64)
                                                            /* __verity_ecm_begin */
                                                            let ok := 0
                                                            {
                                                                let __lsv_sig := add(base, 196)
                                                                let __lsv_len := 7740
                                                                let __lsv_ptr := sub(__lsv_sig, 132)
                                                                mstore(add(__lsv_sig, __lsv_len), 0)
                                                                mstore(__lsv_ptr, shl(224, 3725772352))
                                                                mstore(add(__lsv_ptr, 4), publicKey)
                                                                mstore(add(__lsv_ptr, 36), digest)
                                                                mstore(add(__lsv_ptr, 68), 96)
                                                                mstore(add(__lsv_ptr, 100), __lsv_len)
                                                                let __lsv_ok := staticcall(gas(), loadimmutable("verifierAddr"), __lsv_ptr, add(132, and(add(__lsv_len, 31), not(31))), 0, 32)
                                                                if iszero(__lsv_ok) {
                                                                    returndatacopy(0, 0, returndatasize())
                                                                    revert(0, returndatasize())
                                                                }
                                                                if lt(returndatasize(), 32) {
                                                                    revert(0, 0)
                                                                }
                                                                ok := mload(0)
                                                                if gt(ok, 1) {
                                                                    revert(0, 0)
                                                                }
                                                            }
                                                            /* __verity_ecm_end */
                                                            {
                                                                let __ite_cond_2 := eq(ok, 1)
                                                                if __ite_cond_2 {
                                                                    __ret0 := 0
                                                                    leave
                                                                }
                                                                if iszero(__ite_cond_2) {
                                                                    __ret0 := 1
                                                                    leave
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                                if iszero(__ite_cond_15) {
                                                    {
                                                        let __ite_cond_4 := or(iszero(iszero(and(iszero(iszero(eq(tag, 1275134209))), iszero(iszero(eq(size, 7776)))))), iszero(iszero(and(iszero(iszero(eq(tag, 1275134210))), iszero(iszero(eq(size, 36)))))))
                                                        if __ite_cond_4 {
                                                            {
                                                                let __ite_cond_2 := or(iszero(iszero(iszero(eq(nonceMode, 0)))), iszero(iszero(eq(loadimmutable("aggregatorAddr"), 0))))
                                                                if __ite_cond_2 {
                                                                    __ret0 := 1
                                                                    leave
                                                                }
                                                                if iszero(__ite_cond_2) {
                                                                    __ret0 := loadimmutable("aggregatorAddr")
                                                                    leave
                                                                }
                                                            }
                                                        }
                                                        if iszero(__ite_cond_4) {
                                                            __ret0 := 1
                                                            leave
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        function internal_internal_checkSignature(id, _requester, hash, signature_data_offset, signature_length) -> __ret0 {
            let sender := caller()
            let flag := sload(mappingSlot(mappingSlot(1, sender), id))
            let key := sload(mappingSlot(mappingSlot(0, sender), id))
            {
                let __ite_cond_19 := or(iszero(iszero(or(iszero(iszero(iszero(eq(shl(32, id), 0)))), iszero(iszero(eq(flag, 0)))))), iszero(iszero(iszero(eq(signature_length, 7776)))))
                if __ite_cond_19 {
                    __ret0 := 115792089210356248756420345214020892766250353992003419616917011526809519390720
                    leave
                }
                if iszero(__ite_cond_19) {
                    let base := mload(64)
                    calldatacopy(add(base, 160), signature_data_offset, signature_length)
                    let tag := shr(224, mload(add(base, 160)))
                    let publicKey := mload(add(base, 164))
                    {
                        let __ite_cond_12 := or(iszero(iszero(iszero(eq(tag, 1275134208)))), iszero(iszero(iszero(eq(publicKey, key)))))
                        if __ite_cond_12 {
                            __ret0 := 115792089210356248756420345214020892766250353992003419616917011526809519390720
                            leave
                        }
                        if iszero(__ite_cond_12) {
                            let cid := chainid()
                            mstore(base, 26145770288346976296438946416726547050561287489120690159695403158126988209647)
                            mstore(add(base, 32), cid)
                            mstore(add(base, 64), sender)
                            mstore(add(base, 96), hash)
                            let digest := keccak256(base, 128)
                            /* __verity_ecm_begin */
                            let ok := 0
                            {
                                let __lsv_sig := add(base, 196)
                                let __lsv_len := 7740
                                let __lsv_ptr := sub(__lsv_sig, 132)
                                mstore(add(__lsv_sig, __lsv_len), 0)
                                mstore(__lsv_ptr, shl(224, 3725772352))
                                mstore(add(__lsv_ptr, 4), publicKey)
                                mstore(add(__lsv_ptr, 36), digest)
                                mstore(add(__lsv_ptr, 68), 96)
                                mstore(add(__lsv_ptr, 100), __lsv_len)
                                let __lsv_ok := staticcall(gas(), loadimmutable("verifierAddr"), __lsv_ptr, add(132, and(add(__lsv_len, 31), not(31))), 0, 32)
                                if iszero(__lsv_ok) {
                                    returndatacopy(0, 0, returndatasize())
                                    revert(0, returndatasize())
                                }
                                if lt(returndatasize(), 32) {
                                    revert(0, 0)
                                }
                                ok := mload(0)
                                if gt(ok, 1) {
                                    revert(0, 0)
                                }
                            }
                            /* __verity_ecm_end */
                            {
                                let __ite_cond_2 := eq(ok, 1)
                                if __ite_cond_2 {
                                    __ret0 := 10019309979067222254582373821846632475949454479833780424560900009889672200192
                                    leave
                                }
                                if iszero(__ite_cond_2) {
                                    __ret0 := 115792089210356248756420345214020892766250353992003419616917011526809519390720
                                    leave
                                }
                            }
                        }
                    }
                }
            }
        }
        let __imm_verifierAddr := 0
        let __imm_aggregatorAddr := 0
        let argsOffset := add(dataoffset("runtime"), datasize("runtime"))
        let argsSize := sub(codesize(), argsOffset)
        let argsEnd := add(128, argsSize)
        codecopy(128, argsOffset, argsSize)
        mstore(64, and(add(argsEnd, 31), not(31)))
        if lt(argsEnd, 192) {
            revert(0, 0)
        }
        let verifier := and(mload(128), 0xffffffffffffffffffffffffffffffffffffffff)
        if iszero(eq(verifier, mload(128))) {
            revert(0, 0)
        }
        let aggregator := and(mload(160), 0xffffffffffffffffffffffffffffffffffffffff)
        if iszero(eq(aggregator, mload(160))) {
            revert(0, 0)
        }
        let arg0 := verifier
        let arg1 := aggregator
        __imm_verifierAddr := verifier
        __imm_aggregatorAddr := aggregator
        if iszero(iszero(eq(extcodesize(verifier), 0))) {
            {
                let __err_ptr := mload(64)
                mstore(add(__err_ptr, 0), 0x496e76616c6964436f6e66696775726174696f6e282900000000000000000000)
                let __err_hash := keccak256(__err_ptr, 22)
                let __err_selector := shl(224, shr(224, __err_hash))
                mstore(0, __err_selector)
                let __err_tail := 0
                revert(0, add(4, __err_tail))
            }
        }
        if iszero(or(iszero(iszero(eq(aggregator, 0))), iszero(iszero(iszero(eq(extcodesize(aggregator), 0)))))) {
            {
                let __err_ptr := mload(64)
                mstore(add(__err_ptr, 0), 0x496e76616c6964436f6e66696775726174696f6e282900000000000000000000)
                let __err_hash := keccak256(__err_ptr, 22)
                let __err_selector := shl(224, shr(224, __err_hash))
                mstore(0, __err_selector)
                let __err_tail := 0
                revert(0, add(4, __err_tail))
            }
        }
        datacopy(0, dataoffset("runtime"), datasize("runtime"))
        setimmutable(0, "verifierAddr", __imm_verifierAddr)
        setimmutable(0, "aggregatorAddr", __imm_aggregatorAddr)
        return(0, datasize("runtime"))
    }
    object "runtime" {
        code {
            function mappingSlot(baseSlot, key) -> slot {
                mstore(0, key)
                mstore(32, baseSlot)
                slot := keccak256(0, 64)
            }
            function __verity_param_dynamic_head_word_calldata_checked(data_offset, word_offset) -> word {
                let __head_word_pos := add(data_offset, mul(word_offset, 32))
                if gt(__head_word_pos, sub(calldatasize(), 32)) {
                    revert(0, 0)
                }
                word := calldataload(__head_word_pos)
            }
            function __verity_param_dynamic_head_word_memory_checked(data_offset, word_offset) -> word {
                let __head_word_pos := add(data_offset, mul(word_offset, 32))
                word := mload(__head_word_pos)
            }
            function __verity_param_dynamic_member_length_calldata_checked(data_offset, word_offset) -> word {
                let __member_rel_offset := calldataload(add(data_offset, mul(word_offset, 32)))
                let __member_data_pos := add(data_offset, __member_rel_offset)
                if gt(__member_data_pos, sub(calldatasize(), 32)) {
                    revert(0, 0)
                }
                word := calldataload(__member_data_pos)
            }
            function __verity_param_dynamic_member_length_memory_checked(data_offset, word_offset) -> word {
                let __member_rel_offset := mload(add(data_offset, mul(word_offset, 32)))
                let __member_data_pos := add(data_offset, __member_rel_offset)
                word := mload(__member_data_pos)
            }
            function __verity_param_dynamic_member_data_offset_calldata_checked(data_offset, word_offset) -> word {
                let __member_rel_offset := calldataload(add(data_offset, mul(word_offset, 32)))
                let __member_data_pos := add(data_offset, __member_rel_offset)
                if gt(__member_data_pos, sub(calldatasize(), 32)) {
                    revert(0, 0)
                }
                word := add(__member_data_pos, 32)
            }
            function __verity_param_dynamic_member_data_offset_memory_checked(data_offset, word_offset) -> word {
                let __member_rel_offset := mload(add(data_offset, mul(word_offset, 32)))
                let __member_data_pos := add(data_offset, __member_rel_offset)
                word := add(__member_data_pos, 32)
            }
            function __verity_param_dynamic_member_element_calldata_checked(data_offset, word_offset, inner_index) -> word {
                let __member_rel_offset := calldataload(add(data_offset, mul(word_offset, 32)))
                let __member_data_pos := add(data_offset, __member_rel_offset)
                let __member_length := calldataload(__member_data_pos)
                if iszero(lt(inner_index, __member_length)) {
                    revert(0, 0)
                }
                let __word_pos := add(__member_data_pos, add(32, mul(inner_index, 32)))
                if gt(__word_pos, sub(calldatasize(), 32)) {
                    revert(0, 0)
                }
                word := calldataload(__word_pos)
            }
            function __verity_param_dynamic_member_element_memory_checked(data_offset, word_offset, inner_index) -> word {
                let __member_rel_offset := mload(add(data_offset, mul(word_offset, 32)))
                let __member_data_pos := add(data_offset, __member_rel_offset)
                let __member_length := mload(__member_data_pos)
                if iszero(lt(inner_index, __member_length)) {
                    revert(0, 0)
                }
                let __word_pos := add(__member_data_pos, add(32, mul(inner_index, 32)))
                word := mload(__word_pos)
            }
            function internal_internal_VERIFIER() -> __ret0 {
                __ret0 := loadimmutable("verifierAddr")
                leave
            }
            function internal_internal_AGGREGATOR() -> __ret0 {
                __ret0 := loadimmutable("aggregatorAddr")
                leave
            }
            function internal_internal_onInstall(data_data_offset, data_length) {
                if iszero(eq(data_length, 36)) {
                    {
                        let __err_ptr := mload(64)
                        mstore(add(__err_ptr, 0), 0x496e76616c69644b657944617461282900000000000000000000000000000000)
                        let __err_hash := keccak256(__err_ptr, 16)
                        let __err_selector := shl(224, shr(224, __err_hash))
                        mstore(0, __err_selector)
                        let __err_tail := 0
                        revert(0, add(4, __err_tail))
                    }
                }
                let sender := caller()
                let base := mload(64)
                calldatacopy(base, data_data_offset, data_length)
                let permission := shl(224, shr(224, mload(base)))
                let key := mload(add(base, 4))
                let flag := sload(mappingSlot(mappingSlot(1, sender), permission))
                if iszero(eq(flag, 0)) {
                    {
                        let __err_ptr := mload(64)
                        mstore(add(__err_ptr, 0), 0x4b6579416c7265616479496e7374616c6c656428290000000000000000000000)
                        let __err_hash := keccak256(__err_ptr, 21)
                        let __err_selector := shl(224, shr(224, __err_hash))
                        mstore(0, __err_selector)
                        let __err_tail := 0
                        revert(0, add(4, __err_tail))
                    }
                }
                sstore(mappingSlot(mappingSlot(0, sender), permission), key)
                sstore(mappingSlot(mappingSlot(1, sender), permission), 1)
                let count := sload(mappingSlot(2, sender))
                sstore(mappingSlot(2, sender), add(count, 1))
                {
                    let __evt_ptr := mload(64)
                    mstore(add(__evt_ptr, 0), 0x4b6579496e7374616c6c656428616464726573732c6279746573342c62797465)
                    mstore(add(__evt_ptr, 32), 0x7333322900000000000000000000000000000000000000000000000000000000)
                    let __evt_topic0 := keccak256(__evt_ptr, 36)
                    mstore(add(__evt_ptr, 0), key)
                    log3(__evt_ptr, 32, __evt_topic0, and(sender, 0xffffffffffffffffffffffffffffffffffffffff), and(permission, 115792089210356248756420345214020892766250353992003419616917011526809519390720))
                }
                leave
            }
            function internal_internal_onUninstall(data_data_offset, data_length) {
                if iszero(eq(data_length, 4)) {
                    {
                        let __err_ptr := mload(64)
                        mstore(add(__err_ptr, 0), 0x496e76616c69644b657944617461282900000000000000000000000000000000)
                        let __err_hash := keccak256(__err_ptr, 16)
                        let __err_selector := shl(224, shr(224, __err_hash))
                        mstore(0, __err_selector)
                        let __err_tail := 0
                        revert(0, add(4, __err_tail))
                    }
                }
                let sender := caller()
                let base := mload(64)
                calldatacopy(base, data_data_offset, data_length)
                let permission := shl(224, shr(224, mload(base)))
                let flag := sload(mappingSlot(mappingSlot(1, sender), permission))
                if iszero(iszero(eq(flag, 0))) {
                    {
                        let __err_ptr := mload(64)
                        mstore(add(__err_ptr, 0), 0x556e65787065637465644b657928290000000000000000000000000000000000)
                        let __err_hash := keccak256(__err_ptr, 15)
                        let __err_selector := shl(224, shr(224, __err_hash))
                        mstore(0, __err_selector)
                        let __err_tail := 0
                        revert(0, add(4, __err_tail))
                    }
                }
                let oldKey := sload(mappingSlot(mappingSlot(0, sender), permission))
                sstore(mappingSlot(mappingSlot(0, sender), permission), 0)
                sstore(mappingSlot(mappingSlot(1, sender), permission), 0)
                let count := sload(mappingSlot(2, sender))
                sstore(mappingSlot(2, sender), sub(count, 1))
                {
                    let __evt_ptr := mload(64)
                    mstore(add(__evt_ptr, 0), 0x4b657952656d6f76656428616464726573732c6279746573342c627974657333)
                    mstore(add(__evt_ptr, 32), 0x3229000000000000000000000000000000000000000000000000000000000000)
                    let __evt_topic0 := keccak256(__evt_ptr, 34)
                    mstore(add(__evt_ptr, 0), oldKey)
                    log3(__evt_ptr, 32, __evt_topic0, and(sender, 0xffffffffffffffffffffffffffffffffffffffff), and(permission, 115792089210356248756420345214020892766250353992003419616917011526809519390720))
                }
                leave
            }
            function internal_internal_replaceKey(permission, expected, replacement) {
                let sender := caller()
                let flag := sload(mappingSlot(mappingSlot(1, sender), permission))
                let key := sload(mappingSlot(mappingSlot(0, sender), permission))
                if iszero(and(iszero(iszero(iszero(eq(flag, 0)))), iszero(iszero(eq(key, expected))))) {
                    {
                        let __err_ptr := mload(64)
                        mstore(add(__err_ptr, 0), 0x556e65787065637465644b657928290000000000000000000000000000000000)
                        let __err_hash := keccak256(__err_ptr, 15)
                        let __err_selector := shl(224, shr(224, __err_hash))
                        mstore(0, __err_selector)
                        let __err_tail := 0
                        revert(0, add(4, __err_tail))
                    }
                }
                sstore(mappingSlot(mappingSlot(0, sender), permission), replacement)
                {
                    let __evt_ptr := mload(64)
                    mstore(add(__evt_ptr, 0), 0x4b65795265706c6163656428616464726573732c6279746573342c6279746573)
                    mstore(add(__evt_ptr, 32), 0x33322c6279746573333229000000000000000000000000000000000000000000)
                    let __evt_topic0 := keccak256(__evt_ptr, 43)
                    mstore(add(__evt_ptr, 0), expected)
                    mstore(add(__evt_ptr, 32), replacement)
                    log3(__evt_ptr, 64, __evt_topic0, and(sender, 0xffffffffffffffffffffffffffffffffffffffff), and(permission, 115792089210356248756420345214020892766250353992003419616917011526809519390720))
                }
                leave
            }
            function internal_internal_keyOf(account, permission) -> __ret0, __ret1 {
                let key := sload(mappingSlot(mappingSlot(0, account), permission))
                let flag := sload(mappingSlot(mappingSlot(1, account), permission))
                __ret0 := key
                __ret1 := iszero(eq(flag, 0))
                leave
            }
            function internal_internal_isModuleType(moduleTypeId) -> __ret0 {
                __ret0 := eq(moduleTypeId, 6)
                leave
            }
            function internal_internal_isInitialized(account) -> __ret0 {
                let count := sload(mappingSlot(2, account))
                __ret0 := iszero(eq(count, 0))
                leave
            }
            function internal_internal_checkUserOpSignature(id, op_data_offset, userOpHash) -> __ret0 {
                let start := add(4, calldataload(36))
                if gt(calldataload(36), 18446744073709551615) {
                    revert(0, 0)
                }
                if slt(sub(calldatasize(), start), 288) {
                    revert(0, 0)
                }
                {
                    let __ite_cond_47 := iszero(eq(shl(32, id), 0))
                    if __ite_cond_47 {
                        __ret0 := 1
                        leave
                    }
                    if iszero(__ite_cond_47) {
                        let head := add(4, calldataload(36))
                        if iszero(eq(shr(160, calldataload(head)), 0)) {
                            revert(0, 0)
                        }
                        let sender := caller()
                        let flag := sload(mappingSlot(mappingSlot(1, sender), id))
                        let key := sload(mappingSlot(mappingSlot(0, sender), id))
                        let nonceMode := shr(248, __verity_param_dynamic_head_word_calldata_checked(op_data_offset, 1))
                        {
                            let __ite_cond_37 := or(iszero(iszero(iszero(eq(sender, and(__verity_param_dynamic_head_word_calldata_checked(op_data_offset, 0), 1461501637330902918203684832716283019655932542975))))), iszero(iszero(eq(flag, 0))))
                            if __ite_cond_37 {
                                __ret0 := 1
                                leave
                            }
                            if iszero(__ite_cond_37) {
                                let tail := add(4, calldataload(36))
                                let rel := calldataload(add(tail, 256))
                                {
                                    let __ite_cond_1 := slt(rel, sub(sub(calldatasize(), tail), 31))
                                    if __ite_cond_1 {
                                    }
                                    if iszero(__ite_cond_1) {
                                        revert(0, 0)
                                    }
                                }
                                let length := calldataload(add(tail, rel))
                                if gt(length, 18446744073709551615) {
                                    revert(0, 0)
                                }
                                if sgt(add(add(tail, rel), 32), sub(calldatasize(), length)) {
                                    revert(0, 0)
                                }
                                let size := __verity_param_dynamic_member_length_calldata_checked(op_data_offset, 8)
                                {
                                    let __ite_cond_24 := and(iszero(iszero(iszero(eq(size, 7776)))), iszero(iszero(iszero(eq(size, 36)))))
                                    if __ite_cond_24 {
                                        __ret0 := 1
                                        leave
                                    }
                                    if iszero(__ite_cond_24) {
                                        let base := mload(64)
                                        calldatacopy(add(base, 160), __verity_param_dynamic_member_data_offset_calldata_checked(op_data_offset, 8), __verity_param_dynamic_member_length_calldata_checked(op_data_offset, 8))
                                        let tag := shr(224, mload(add(base, 160)))
                                        let publicKey := mload(add(base, 164))
                                        {
                                            let __ite_cond_17 := iszero(eq(publicKey, key))
                                            if __ite_cond_17 {
                                                __ret0 := 1
                                                leave
                                            }
                                            if iszero(__ite_cond_17) {
                                                {
                                                    let __ite_cond_15 := and(iszero(iszero(eq(tag, 1275134208))), iszero(iszero(eq(size, 7776))))
                                                    if __ite_cond_15 {
                                                        {
                                                            let __ite_cond_9 := and(iszero(iszero(iszero(eq(nonceMode, 0)))), iszero(iszero(iszero(eq(nonceMode, 8)))))
                                                            if __ite_cond_9 {
                                                                __ret0 := 1
                                                                leave
                                                            }
                                                            if iszero(__ite_cond_9) {
                                                                mstore(base, 99993298394366689173206767645226037985542688083758817845340853176246671090238)
                                                                mstore(add(base, 32), userOpHash)
                                                                let digest := keccak256(base, 64)
                                                                /* __verity_ecm_begin */
                                                                let ok := 0
                                                                {
                                                                    let __lsv_sig := add(base, 196)
                                                                    let __lsv_len := 7740
                                                                    let __lsv_ptr := sub(__lsv_sig, 132)
                                                                    mstore(add(__lsv_sig, __lsv_len), 0)
                                                                    mstore(__lsv_ptr, shl(224, 3725772352))
                                                                    mstore(add(__lsv_ptr, 4), publicKey)
                                                                    mstore(add(__lsv_ptr, 36), digest)
                                                                    mstore(add(__lsv_ptr, 68), 96)
                                                                    mstore(add(__lsv_ptr, 100), __lsv_len)
                                                                    let __lsv_ok := staticcall(gas(), loadimmutable("verifierAddr"), __lsv_ptr, add(132, and(add(__lsv_len, 31), not(31))), 0, 32)
                                                                    if iszero(__lsv_ok) {
                                                                        returndatacopy(0, 0, returndatasize())
                                                                        revert(0, returndatasize())
                                                                    }
                                                                    if lt(returndatasize(), 32) {
                                                                        revert(0, 0)
                                                                    }
                                                                    ok := mload(0)
                                                                    if gt(ok, 1) {
                                                                        revert(0, 0)
                                                                    }
                                                                }
                                                                /* __verity_ecm_end */
                                                                {
                                                                    let __ite_cond_2 := eq(ok, 1)
                                                                    if __ite_cond_2 {
                                                                        __ret0 := 0
                                                                        leave
                                                                    }
                                                                    if iszero(__ite_cond_2) {
                                                                        __ret0 := 1
                                                                        leave
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                    if iszero(__ite_cond_15) {
                                                        {
                                                            let __ite_cond_4 := or(iszero(iszero(and(iszero(iszero(eq(tag, 1275134209))), iszero(iszero(eq(size, 7776)))))), iszero(iszero(and(iszero(iszero(eq(tag, 1275134210))), iszero(iszero(eq(size, 36)))))))
                                                            if __ite_cond_4 {
                                                                {
                                                                    let __ite_cond_2 := or(iszero(iszero(iszero(eq(nonceMode, 0)))), iszero(iszero(eq(loadimmutable("aggregatorAddr"), 0))))
                                                                    if __ite_cond_2 {
                                                                        __ret0 := 1
                                                                        leave
                                                                    }
                                                                    if iszero(__ite_cond_2) {
                                                                        __ret0 := loadimmutable("aggregatorAddr")
                                                                        leave
                                                                    }
                                                                }
                                                            }
                                                            if iszero(__ite_cond_4) {
                                                                __ret0 := 1
                                                                leave
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            function internal_internal_checkSignature(id, _requester, hash, signature_data_offset, signature_length) -> __ret0 {
                let sender := caller()
                let flag := sload(mappingSlot(mappingSlot(1, sender), id))
                let key := sload(mappingSlot(mappingSlot(0, sender), id))
                {
                    let __ite_cond_19 := or(iszero(iszero(or(iszero(iszero(iszero(eq(shl(32, id), 0)))), iszero(iszero(eq(flag, 0)))))), iszero(iszero(iszero(eq(signature_length, 7776)))))
                    if __ite_cond_19 {
                        __ret0 := 115792089210356248756420345214020892766250353992003419616917011526809519390720
                        leave
                    }
                    if iszero(__ite_cond_19) {
                        let base := mload(64)
                        calldatacopy(add(base, 160), signature_data_offset, signature_length)
                        let tag := shr(224, mload(add(base, 160)))
                        let publicKey := mload(add(base, 164))
                        {
                            let __ite_cond_12 := or(iszero(iszero(iszero(eq(tag, 1275134208)))), iszero(iszero(iszero(eq(publicKey, key)))))
                            if __ite_cond_12 {
                                __ret0 := 115792089210356248756420345214020892766250353992003419616917011526809519390720
                                leave
                            }
                            if iszero(__ite_cond_12) {
                                let cid := chainid()
                                mstore(base, 26145770288346976296438946416726547050561287489120690159695403158126988209647)
                                mstore(add(base, 32), cid)
                                mstore(add(base, 64), sender)
                                mstore(add(base, 96), hash)
                                let digest := keccak256(base, 128)
                                /* __verity_ecm_begin */
                                let ok := 0
                                {
                                    let __lsv_sig := add(base, 196)
                                    let __lsv_len := 7740
                                    let __lsv_ptr := sub(__lsv_sig, 132)
                                    mstore(add(__lsv_sig, __lsv_len), 0)
                                    mstore(__lsv_ptr, shl(224, 3725772352))
                                    mstore(add(__lsv_ptr, 4), publicKey)
                                    mstore(add(__lsv_ptr, 36), digest)
                                    mstore(add(__lsv_ptr, 68), 96)
                                    mstore(add(__lsv_ptr, 100), __lsv_len)
                                    let __lsv_ok := staticcall(gas(), loadimmutable("verifierAddr"), __lsv_ptr, add(132, and(add(__lsv_len, 31), not(31))), 0, 32)
                                    if iszero(__lsv_ok) {
                                        returndatacopy(0, 0, returndatasize())
                                        revert(0, returndatasize())
                                    }
                                    if lt(returndatasize(), 32) {
                                        revert(0, 0)
                                    }
                                    ok := mload(0)
                                    if gt(ok, 1) {
                                        revert(0, 0)
                                    }
                                }
                                /* __verity_ecm_end */
                                {
                                    let __ite_cond_2 := eq(ok, 1)
                                    if __ite_cond_2 {
                                        __ret0 := 10019309979067222254582373821846632475949454479833780424560900009889672200192
                                        leave
                                    }
                                    if iszero(__ite_cond_2) {
                                        __ret0 := 115792089210356248756420345214020892766250353992003419616917011526809519390720
                                        leave
                                    }
                                }
                            }
                        }
                    }
                }
            }
            mstore(64, 128)
            {
                let __has_selector := iszero(lt(calldatasize(), 4))
                if iszero(__has_selector) {
                    revert(0, 0)
                }
                if __has_selector {
                    switch shr(224, calldataload(0))
                    case 0x08c84e70 {
                        /* VERIFIER() */
                        if callvalue() {
                            revert(0, 0)
                        }
                        if lt(calldatasize(), 4) {
                            revert(0, 0)
                        }
                        if lt(calldatasize(), 4) {
                            revert(0, 0)
                        }
                        mstore(0, loadimmutable("verifierAddr"))
                        return(0, 32)
                    }
                    case 0xeb365adc {
                        /* AGGREGATOR() */
                        if callvalue() {
                            revert(0, 0)
                        }
                        if lt(calldatasize(), 4) {
                            revert(0, 0)
                        }
                        if lt(calldatasize(), 4) {
                            revert(0, 0)
                        }
                        mstore(0, loadimmutable("aggregatorAddr"))
                        return(0, 32)
                    }
                    case 0x6d61fe70 {
                        /* onInstall() */
                        if lt(calldatasize(), 36) {
                            revert(0, 0)
                        }
                        if lt(calldatasize(), 36) {
                            revert(0, 0)
                        }
                        let data_offset := calldataload(4)
                        if lt(data_offset, 32) {
                            revert(0, 0)
                        }
                        if gt(data_offset, sub(calldatasize(), 36)) {
                            revert(0, 0)
                        }
                        let data_abs_offset := add(4, data_offset)
                        let data_length := calldataload(data_abs_offset)
                        let data_tail_head_end := add(data_abs_offset, 32)
                        let data_tail_remaining := sub(calldatasize(), data_tail_head_end)
                        if gt(data_length, data_tail_remaining) {
                            revert(0, 0)
                        }
                        let data_data_offset := data_tail_head_end
                        if iszero(eq(data_length, 36)) {
                            {
                                let __err_ptr := mload(64)
                                mstore(add(__err_ptr, 0), 0x496e76616c69644b657944617461282900000000000000000000000000000000)
                                let __err_hash := keccak256(__err_ptr, 16)
                                let __err_selector := shl(224, shr(224, __err_hash))
                                mstore(0, __err_selector)
                                let __err_tail := 0
                                revert(0, add(4, __err_tail))
                            }
                        }
                        let sender := caller()
                        let base := mload(64)
                        calldatacopy(base, data_data_offset, data_length)
                        let permission := shl(224, shr(224, mload(base)))
                        let key := mload(add(base, 4))
                        let flag := sload(mappingSlot(mappingSlot(1, sender), permission))
                        if iszero(eq(flag, 0)) {
                            {
                                let __err_ptr := mload(64)
                                mstore(add(__err_ptr, 0), 0x4b6579416c7265616479496e7374616c6c656428290000000000000000000000)
                                let __err_hash := keccak256(__err_ptr, 21)
                                let __err_selector := shl(224, shr(224, __err_hash))
                                mstore(0, __err_selector)
                                let __err_tail := 0
                                revert(0, add(4, __err_tail))
                            }
                        }
                        sstore(mappingSlot(mappingSlot(0, sender), permission), key)
                        sstore(mappingSlot(mappingSlot(1, sender), permission), 1)
                        let count := sload(mappingSlot(2, sender))
                        sstore(mappingSlot(2, sender), add(count, 1))
                        {
                            let __evt_ptr := mload(64)
                            mstore(add(__evt_ptr, 0), 0x4b6579496e7374616c6c656428616464726573732c6279746573342c62797465)
                            mstore(add(__evt_ptr, 32), 0x7333322900000000000000000000000000000000000000000000000000000000)
                            let __evt_topic0 := keccak256(__evt_ptr, 36)
                            mstore(add(__evt_ptr, 0), key)
                            log3(__evt_ptr, 32, __evt_topic0, and(sender, 0xffffffffffffffffffffffffffffffffffffffff), and(permission, 115792089210356248756420345214020892766250353992003419616917011526809519390720))
                        }
                        stop()
                    }
                    case 0x8a91b0e3 {
                        /* onUninstall() */
                        if lt(calldatasize(), 36) {
                            revert(0, 0)
                        }
                        if lt(calldatasize(), 36) {
                            revert(0, 0)
                        }
                        let data_offset := calldataload(4)
                        if lt(data_offset, 32) {
                            revert(0, 0)
                        }
                        if gt(data_offset, sub(calldatasize(), 36)) {
                            revert(0, 0)
                        }
                        let data_abs_offset := add(4, data_offset)
                        let data_length := calldataload(data_abs_offset)
                        let data_tail_head_end := add(data_abs_offset, 32)
                        let data_tail_remaining := sub(calldatasize(), data_tail_head_end)
                        if gt(data_length, data_tail_remaining) {
                            revert(0, 0)
                        }
                        let data_data_offset := data_tail_head_end
                        if iszero(eq(data_length, 4)) {
                            {
                                let __err_ptr := mload(64)
                                mstore(add(__err_ptr, 0), 0x496e76616c69644b657944617461282900000000000000000000000000000000)
                                let __err_hash := keccak256(__err_ptr, 16)
                                let __err_selector := shl(224, shr(224, __err_hash))
                                mstore(0, __err_selector)
                                let __err_tail := 0
                                revert(0, add(4, __err_tail))
                            }
                        }
                        let sender := caller()
                        let base := mload(64)
                        calldatacopy(base, data_data_offset, data_length)
                        let permission := shl(224, shr(224, mload(base)))
                        let flag := sload(mappingSlot(mappingSlot(1, sender), permission))
                        if iszero(iszero(eq(flag, 0))) {
                            {
                                let __err_ptr := mload(64)
                                mstore(add(__err_ptr, 0), 0x556e65787065637465644b657928290000000000000000000000000000000000)
                                let __err_hash := keccak256(__err_ptr, 15)
                                let __err_selector := shl(224, shr(224, __err_hash))
                                mstore(0, __err_selector)
                                let __err_tail := 0
                                revert(0, add(4, __err_tail))
                            }
                        }
                        let oldKey := sload(mappingSlot(mappingSlot(0, sender), permission))
                        sstore(mappingSlot(mappingSlot(0, sender), permission), 0)
                        sstore(mappingSlot(mappingSlot(1, sender), permission), 0)
                        let count := sload(mappingSlot(2, sender))
                        sstore(mappingSlot(2, sender), sub(count, 1))
                        {
                            let __evt_ptr := mload(64)
                            mstore(add(__evt_ptr, 0), 0x4b657952656d6f76656428616464726573732c6279746573342c627974657333)
                            mstore(add(__evt_ptr, 32), 0x3229000000000000000000000000000000000000000000000000000000000000)
                            let __evt_topic0 := keccak256(__evt_ptr, 34)
                            mstore(add(__evt_ptr, 0), oldKey)
                            log3(__evt_ptr, 32, __evt_topic0, and(sender, 0xffffffffffffffffffffffffffffffffffffffff), and(permission, 115792089210356248756420345214020892766250353992003419616917011526809519390720))
                        }
                        stop()
                    }
                    case 0x17d86b3f {
                        /* replaceKey() */
                        if callvalue() {
                            revert(0, 0)
                        }
                        if lt(calldatasize(), 100) {
                            revert(0, 0)
                        }
                        if lt(calldatasize(), 100) {
                            revert(0, 0)
                        }
                        let permission := and(calldataload(4), 115792089210356248756420345214020892766250353992003419616917011526809519390720)
                        if iszero(eq(permission, calldataload(4))) {
                            revert(0, 0)
                        }
                        let expected := calldataload(36)
                        let replacement := calldataload(68)
                        let sender := caller()
                        let flag := sload(mappingSlot(mappingSlot(1, sender), permission))
                        let key := sload(mappingSlot(mappingSlot(0, sender), permission))
                        if iszero(and(iszero(iszero(iszero(eq(flag, 0)))), iszero(iszero(eq(key, expected))))) {
                            {
                                let __err_ptr := mload(64)
                                mstore(add(__err_ptr, 0), 0x556e65787065637465644b657928290000000000000000000000000000000000)
                                let __err_hash := keccak256(__err_ptr, 15)
                                let __err_selector := shl(224, shr(224, __err_hash))
                                mstore(0, __err_selector)
                                let __err_tail := 0
                                revert(0, add(4, __err_tail))
                            }
                        }
                        sstore(mappingSlot(mappingSlot(0, sender), permission), replacement)
                        {
                            let __evt_ptr := mload(64)
                            mstore(add(__evt_ptr, 0), 0x4b65795265706c6163656428616464726573732c6279746573342c6279746573)
                            mstore(add(__evt_ptr, 32), 0x33322c6279746573333229000000000000000000000000000000000000000000)
                            let __evt_topic0 := keccak256(__evt_ptr, 43)
                            mstore(add(__evt_ptr, 0), expected)
                            mstore(add(__evt_ptr, 32), replacement)
                            log3(__evt_ptr, 64, __evt_topic0, and(sender, 0xffffffffffffffffffffffffffffffffffffffff), and(permission, 115792089210356248756420345214020892766250353992003419616917011526809519390720))
                        }
                        stop()
                    }
                    case 0xf3190c21 {
                        /* keyOf() */
                        if callvalue() {
                            revert(0, 0)
                        }
                        if lt(calldatasize(), 68) {
                            revert(0, 0)
                        }
                        if lt(calldatasize(), 68) {
                            revert(0, 0)
                        }
                        let account := and(calldataload(4), 0xffffffffffffffffffffffffffffffffffffffff)
                        if iszero(eq(account, calldataload(4))) {
                            revert(0, 0)
                        }
                        let permission := and(calldataload(36), 115792089210356248756420345214020892766250353992003419616917011526809519390720)
                        if iszero(eq(permission, calldataload(36))) {
                            revert(0, 0)
                        }
                        let key := sload(mappingSlot(mappingSlot(0, account), permission))
                        let flag := sload(mappingSlot(mappingSlot(1, account), permission))
                        mstore(0, key)
                        mstore(32, iszero(eq(flag, 0)))
                        return(0, 64)
                    }
                    case 0xecd05961 {
                        /* isModuleType() */
                        if callvalue() {
                            revert(0, 0)
                        }
                        if lt(calldatasize(), 36) {
                            revert(0, 0)
                        }
                        if lt(calldatasize(), 36) {
                            revert(0, 0)
                        }
                        let moduleTypeId := calldataload(4)
                        mstore(0, eq(moduleTypeId, 6))
                        return(0, 32)
                    }
                    case 0xd60b347f {
                        /* isInitialized() */
                        if callvalue() {
                            revert(0, 0)
                        }
                        if lt(calldatasize(), 36) {
                            revert(0, 0)
                        }
                        if lt(calldatasize(), 36) {
                            revert(0, 0)
                        }
                        let account := and(calldataload(4), 0xffffffffffffffffffffffffffffffffffffffff)
                        if iszero(eq(account, calldataload(4))) {
                            revert(0, 0)
                        }
                        let count := sload(mappingSlot(2, account))
                        mstore(0, iszero(eq(count, 0)))
                        return(0, 32)
                    }
                    case 0x0ccab7a1 {
                        /* checkUserOpSignature() */
                        if lt(calldatasize(), 100) {
                            revert(0, 0)
                        }
                        if lt(calldatasize(), 100) {
                            revert(0, 0)
                        }
                        let id := calldataload(4)
                        let op_offset := calldataload(36)
                        if lt(op_offset, 96) {
                            revert(0, 0)
                        }
                        if gt(op_offset, sub(calldatasize(), 36)) {
                            revert(0, 0)
                        }
                        let op_abs_offset := add(4, op_offset)
                        let op_data_offset := op_abs_offset
                        let userOpHash := calldataload(68)
                        let start := add(4, calldataload(36))
                        if gt(calldataload(36), 18446744073709551615) {
                            revert(0, 0)
                        }
                        if slt(sub(calldatasize(), start), 288) {
                            revert(0, 0)
                        }
                        {
                            let __ite_cond_47 := iszero(eq(shl(32, id), 0))
                            if __ite_cond_47 {
                                mstore(0, 1)
                                return(0, 32)
                            }
                            if iszero(__ite_cond_47) {
                                let head := add(4, calldataload(36))
                                if iszero(eq(shr(160, calldataload(head)), 0)) {
                                    revert(0, 0)
                                }
                                let sender := caller()
                                let flag := sload(mappingSlot(mappingSlot(1, sender), id))
                                let key := sload(mappingSlot(mappingSlot(0, sender), id))
                                let nonceMode := shr(248, __verity_param_dynamic_head_word_calldata_checked(op_data_offset, 1))
                                {
                                    let __ite_cond_37 := or(iszero(iszero(iszero(eq(sender, and(__verity_param_dynamic_head_word_calldata_checked(op_data_offset, 0), 1461501637330902918203684832716283019655932542975))))), iszero(iszero(eq(flag, 0))))
                                    if __ite_cond_37 {
                                        mstore(0, 1)
                                        return(0, 32)
                                    }
                                    if iszero(__ite_cond_37) {
                                        let tail := add(4, calldataload(36))
                                        let rel := calldataload(add(tail, 256))
                                        {
                                            let __ite_cond_1 := slt(rel, sub(sub(calldatasize(), tail), 31))
                                            if __ite_cond_1 {
                                            }
                                            if iszero(__ite_cond_1) {
                                                revert(0, 0)
                                            }
                                        }
                                        let length := calldataload(add(tail, rel))
                                        if gt(length, 18446744073709551615) {
                                            revert(0, 0)
                                        }
                                        if sgt(add(add(tail, rel), 32), sub(calldatasize(), length)) {
                                            revert(0, 0)
                                        }
                                        let size := __verity_param_dynamic_member_length_calldata_checked(op_data_offset, 8)
                                        {
                                            let __ite_cond_24 := and(iszero(iszero(iszero(eq(size, 7776)))), iszero(iszero(iszero(eq(size, 36)))))
                                            if __ite_cond_24 {
                                                mstore(0, 1)
                                                return(0, 32)
                                            }
                                            if iszero(__ite_cond_24) {
                                                let base := mload(64)
                                                calldatacopy(add(base, 160), __verity_param_dynamic_member_data_offset_calldata_checked(op_data_offset, 8), __verity_param_dynamic_member_length_calldata_checked(op_data_offset, 8))
                                                let tag := shr(224, mload(add(base, 160)))
                                                let publicKey := mload(add(base, 164))
                                                {
                                                    let __ite_cond_17 := iszero(eq(publicKey, key))
                                                    if __ite_cond_17 {
                                                        mstore(0, 1)
                                                        return(0, 32)
                                                    }
                                                    if iszero(__ite_cond_17) {
                                                        {
                                                            let __ite_cond_15 := and(iszero(iszero(eq(tag, 1275134208))), iszero(iszero(eq(size, 7776))))
                                                            if __ite_cond_15 {
                                                                {
                                                                    let __ite_cond_9 := and(iszero(iszero(iszero(eq(nonceMode, 0)))), iszero(iszero(iszero(eq(nonceMode, 8)))))
                                                                    if __ite_cond_9 {
                                                                        mstore(0, 1)
                                                                        return(0, 32)
                                                                    }
                                                                    if iszero(__ite_cond_9) {
                                                                        mstore(base, 99993298394366689173206767645226037985542688083758817845340853176246671090238)
                                                                        mstore(add(base, 32), userOpHash)
                                                                        let digest := keccak256(base, 64)
                                                                        /* __verity_ecm_begin */
                                                                        let ok := 0
                                                                        {
                                                                            let __lsv_sig := add(base, 196)
                                                                            let __lsv_len := 7740
                                                                            let __lsv_ptr := sub(__lsv_sig, 132)
                                                                            mstore(add(__lsv_sig, __lsv_len), 0)
                                                                            mstore(__lsv_ptr, shl(224, 3725772352))
                                                                            mstore(add(__lsv_ptr, 4), publicKey)
                                                                            mstore(add(__lsv_ptr, 36), digest)
                                                                            mstore(add(__lsv_ptr, 68), 96)
                                                                            mstore(add(__lsv_ptr, 100), __lsv_len)
                                                                            let __lsv_ok := staticcall(gas(), loadimmutable("verifierAddr"), __lsv_ptr, add(132, and(add(__lsv_len, 31), not(31))), 0, 32)
                                                                            if iszero(__lsv_ok) {
                                                                                returndatacopy(0, 0, returndatasize())
                                                                                revert(0, returndatasize())
                                                                            }
                                                                            if lt(returndatasize(), 32) {
                                                                                revert(0, 0)
                                                                            }
                                                                            ok := mload(0)
                                                                            if gt(ok, 1) {
                                                                                revert(0, 0)
                                                                            }
                                                                        }
                                                                        /* __verity_ecm_end */
                                                                        {
                                                                            let __ite_cond_2 := eq(ok, 1)
                                                                            if __ite_cond_2 {
                                                                                mstore(0, 0)
                                                                                return(0, 32)
                                                                            }
                                                                            if iszero(__ite_cond_2) {
                                                                                mstore(0, 1)
                                                                                return(0, 32)
                                                                            }
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                            if iszero(__ite_cond_15) {
                                                                {
                                                                    let __ite_cond_4 := or(iszero(iszero(and(iszero(iszero(eq(tag, 1275134209))), iszero(iszero(eq(size, 7776)))))), iszero(iszero(and(iszero(iszero(eq(tag, 1275134210))), iszero(iszero(eq(size, 36)))))))
                                                                    if __ite_cond_4 {
                                                                        {
                                                                            let __ite_cond_2 := or(iszero(iszero(iszero(eq(nonceMode, 0)))), iszero(iszero(eq(loadimmutable("aggregatorAddr"), 0))))
                                                                            if __ite_cond_2 {
                                                                                mstore(0, 1)
                                                                                return(0, 32)
                                                                            }
                                                                            if iszero(__ite_cond_2) {
                                                                                mstore(0, loadimmutable("aggregatorAddr"))
                                                                                return(0, 32)
                                                                            }
                                                                        }
                                                                    }
                                                                    if iszero(__ite_cond_4) {
                                                                        mstore(0, 1)
                                                                        return(0, 32)
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    case 0x392dffaf {
                        /* checkSignature() */
                        if callvalue() {
                            revert(0, 0)
                        }
                        if lt(calldatasize(), 132) {
                            revert(0, 0)
                        }
                        if lt(calldatasize(), 132) {
                            revert(0, 0)
                        }
                        let id := calldataload(4)
                        let _requester := and(calldataload(36), 0xffffffffffffffffffffffffffffffffffffffff)
                        if iszero(eq(_requester, calldataload(36))) {
                            revert(0, 0)
                        }
                        let hash := calldataload(68)
                        let signature_offset := calldataload(100)
                        if lt(signature_offset, 128) {
                            revert(0, 0)
                        }
                        if gt(signature_offset, sub(calldatasize(), 36)) {
                            revert(0, 0)
                        }
                        let signature_abs_offset := add(4, signature_offset)
                        let signature_length := calldataload(signature_abs_offset)
                        let signature_tail_head_end := add(signature_abs_offset, 32)
                        let signature_tail_remaining := sub(calldatasize(), signature_tail_head_end)
                        if gt(signature_length, signature_tail_remaining) {
                            revert(0, 0)
                        }
                        let signature_data_offset := signature_tail_head_end
                        let sender := caller()
                        let flag := sload(mappingSlot(mappingSlot(1, sender), id))
                        let key := sload(mappingSlot(mappingSlot(0, sender), id))
                        {
                            let __ite_cond_19 := or(iszero(iszero(or(iszero(iszero(iszero(eq(shl(32, id), 0)))), iszero(iszero(eq(flag, 0)))))), iszero(iszero(iszero(eq(signature_length, 7776)))))
                            if __ite_cond_19 {
                                mstore(0, 115792089210356248756420345214020892766250353992003419616917011526809519390720)
                                return(0, 32)
                            }
                            if iszero(__ite_cond_19) {
                                let base := mload(64)
                                calldatacopy(add(base, 160), signature_data_offset, signature_length)
                                let tag := shr(224, mload(add(base, 160)))
                                let publicKey := mload(add(base, 164))
                                {
                                    let __ite_cond_12 := or(iszero(iszero(iszero(eq(tag, 1275134208)))), iszero(iszero(iszero(eq(publicKey, key)))))
                                    if __ite_cond_12 {
                                        mstore(0, 115792089210356248756420345214020892766250353992003419616917011526809519390720)
                                        return(0, 32)
                                    }
                                    if iszero(__ite_cond_12) {
                                        let cid := chainid()
                                        mstore(base, 26145770288346976296438946416726547050561287489120690159695403158126988209647)
                                        mstore(add(base, 32), cid)
                                        mstore(add(base, 64), sender)
                                        mstore(add(base, 96), hash)
                                        let digest := keccak256(base, 128)
                                        /* __verity_ecm_begin */
                                        let ok := 0
                                        {
                                            let __lsv_sig := add(base, 196)
                                            let __lsv_len := 7740
                                            let __lsv_ptr := sub(__lsv_sig, 132)
                                            mstore(add(__lsv_sig, __lsv_len), 0)
                                            mstore(__lsv_ptr, shl(224, 3725772352))
                                            mstore(add(__lsv_ptr, 4), publicKey)
                                            mstore(add(__lsv_ptr, 36), digest)
                                            mstore(add(__lsv_ptr, 68), 96)
                                            mstore(add(__lsv_ptr, 100), __lsv_len)
                                            let __lsv_ok := staticcall(gas(), loadimmutable("verifierAddr"), __lsv_ptr, add(132, and(add(__lsv_len, 31), not(31))), 0, 32)
                                            if iszero(__lsv_ok) {
                                                returndatacopy(0, 0, returndatasize())
                                                revert(0, returndatasize())
                                            }
                                            if lt(returndatasize(), 32) {
                                                revert(0, 0)
                                            }
                                            ok := mload(0)
                                            if gt(ok, 1) {
                                                revert(0, 0)
                                            }
                                        }
                                        /* __verity_ecm_end */
                                        {
                                            let __ite_cond_2 := eq(ok, 1)
                                            if __ite_cond_2 {
                                                mstore(0, 10019309979067222254582373821846632475949454479833780424560900009889672200192)
                                                return(0, 32)
                                            }
                                            if iszero(__ite_cond_2) {
                                                mstore(0, 115792089210356248756420345214020892766250353992003419616917011526809519390720)
                                                return(0, 32)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    default {
                        revert(0, 0)
                    }
                }
            }
        }
    }
}