object "LeanSphincsVerifier" {
    code {
        mstore(64, 128)
        if callvalue() {
            revert(0, 0)
        }
        function internal_internal_nodeHash(work, adrs, index, node, sibling) -> __ret0 {
            mstore(add(work, 16), adrs)
            {
                let __ite_cond_4 := eq(and(index, 1), 0)
                if __ite_cond_4 {
                    mstore(add(work, 48), node)
                    mstore(add(work, 64), sibling)
                }
                if iszero(__ite_cond_4) {
                    mstore(add(work, 48), sibling)
                    mstore(add(work, 64), node)
                }
            }
            let parent := keccak256(work, 80)
            __ret0 := parent
            leave
        }
        function internal_internal_forsTreeRoot(work, first, forsTree, tree, opening) -> __ret0 {
            let leaf := and(shr(sub(246, mul(10, tree)), first), 1023)
            let idx := or(shl(10, tree), leaf)
            mstore(add(work, 16), or(forsTree, idx))
            mstore(add(work, 48), mload(opening))
            let node := keccak256(work, 64)
            for {
                let __forEach_idx := 0
                let __forEach_count := 10
                let level := 0
            } lt(__forEach_idx, __forEach_count) {
                __forEach_idx := add(__forEach_idx, 1)
            } {
                level := __forEach_idx
                let parent := shr(1, idx)
                let sibling := mload(add(add(opening, 16), mul(16, level)))
                let next := internal_internal_nodeHash(work, or(forsTree, or(shl(32, add(level, 1)), parent)), idx, node, sibling)
                node := next
                idx := parent
            }
            __ret0 := node
            leave
        }
        function internal_internal_chainEnd(work, layerKey, digits, chain, opening) -> __ret0 {
            let digit := and(shr(sub(126, mul(2, chain)), digits), 3)
            let value := mload(opening)
            for {
                let __forEach_idx := 0
                let __forEach_count := sub(3, digit)
                let step := 0
            } lt(__forEach_idx, __forEach_count) {
                __forEach_idx := add(__forEach_idx, 1)
            } {
                step := __forEach_idx
                mstore(add(work, 16), or(or(layerKey, shl(32, chain)), add(digit, step)))
                mstore(add(work, 48), value)
                value := keccak256(work, 64)
            }
            __ret0 := value
            leave
        }
        function internal_internal_pathRoot(work, pathAdrs, height, leaf0, leafNode, opening) -> __ret0 {
            let node := leafNode
            let leaf := leaf0
            for {
                let __forEach_idx := 0
                let __forEach_count := height
                let level := 0
            } lt(__forEach_idx, __forEach_count) {
                __forEach_idx := add(__forEach_idx, 1)
            } {
                level := __forEach_idx
                let parent := shr(1, leaf)
                let sibling := mload(add(opening, mul(16, level)))
                let next := internal_internal_nodeHash(work, or(pathAdrs, or(shl(32, add(level, 1)), parent)), leaf, node, sibling)
                node := next
                leaf := parent
            }
            __ret0 := node
            leave
        }
        function internal_internal_layerRoot(work, layer, index, node, opening) -> __ret0, __ret1 {
            let list := add(work, 96)
            let height := add(8, mul(2, div(layer, 2)))
            let leaf0 := and(index, sub(shl(height, 1), 1))
            let treeAdrs := or(shl(224, layer), shl(128, shr(height, index)))
            let layerKey := or(treeAdrs, shl(64, leaf0))
            mstore(add(work, 16), or(layerKey, shl(96, 7)))
            mstore(add(work, 48), node)
            mstore(add(work, 64), mload(opening))
            let digits := shr(128, keccak256(work, 68))
            let sum := 0
            for {
                let __forEach_idx := 0
                let __forEach_count := 64
                let chain := 0
            } lt(__forEach_idx, __forEach_count) {
                __forEach_idx := add(__forEach_idx, 1)
            } {
                chain := __forEach_idx
                sum := add(sum, and(shr(sub(126, mul(2, chain)), digits), 3))
                let value := internal_internal_chainEnd(work, layerKey, digits, chain, add(add(opening, 4), mul(16, chain)))
                mstore(add(add(list, 48), mul(16, chain)), value)
            }
            mstore(add(list, 16), or(layerKey, shl(96, 1)))
            let leafNode := keccak256(list, 1072)
            let top := internal_internal_pathRoot(work, or(treeAdrs, shl(96, 2)), height, leaf0, leafNode, add(opening, 1028))
            __ret0 := top
            __ret1 := sum
            leave
        }
        function internal_internal_verify(publicKey, digest, signature_data_offset, signature_length) -> __ret0 {
            {
                let __ite_cond_30 := iszero(eq(signature_length, 7740))
                if __ite_cond_30 {
                    __ret0 := 0
                    leave
                }
                if iszero(__ite_cond_30) {
                    let work := mload(64)
                    let list := add(work, 96)
                    let sig := add(work, 1280)
                    calldatacopy(sig, signature_data_offset, signature_length)
                    mstore(work, mload(sig))
                    mstore(add(work, 16), publicKey)
                    mstore(add(work, 48), digest)
                    mstore(add(work, 80), 0)
                    let first := keccak256(work, 84)
                    mstore(add(work, 80), shl(224, 1))
                    let second := keccak256(work, 84)
                    let index0 := and(or(shl(16, first), shr(240, second)), 67108863)
                    mstore(work, publicKey)
                    mstore(list, publicKey)
                    let key := or(shl(128, shr(8, index0)), shl(64, and(index0, 255)))
                    for {
                        let __forEach_idx := 0
                        let __forEach_count := 24
                        let tree := 0
                    } lt(__forEach_idx, __forEach_count) {
                        __forEach_idx := add(__forEach_idx, 1)
                    } {
                        tree := __forEach_idx
                        let root := internal_internal_forsTreeRoot(work, first, or(key, shl(96, 3)), tree, add(add(sig, 16), mul(176, tree)))
                        mstore(add(add(list, 48), mul(16, tree)), root)
                    }
                    mstore(add(list, 16), or(key, shl(96, 4)))
                    let node := keccak256(list, 432)
                    let index := index0
                    let ok := 1
                    for {
                        let __forEach_idx := 0
                        let __forEach_count := 3
                        let layer := 0
                    } lt(__forEach_idx, __forEach_count) {
                        __forEach_idx := add(__forEach_idx, 1)
                    } {
                        layer := __forEach_idx
                        let top, sum := internal_internal_layerRoot(work, layer, index, node, add(add(sig, 4240), mul(1156, layer)))
                        if iszero(eq(sum, 128)) {
                            ok := 0
                        }
                        node := top
                        index := shr(add(8, mul(2, div(layer, 2))), index)
                    }
                    __ret0 := and(iszero(iszero(eq(ok, 1))), iszero(iszero(eq(shr(128, node), and(publicKey, 340282366920938463463374607431768211455)))))
                    leave
                }
            }
        }
        datacopy(0, dataoffset("runtime"), datasize("runtime"))
        return(0, datasize("runtime"))
    }
    object "runtime" {
        code {
            function internal_internal_nodeHash(work, adrs, index, node, sibling) -> __ret0 {
                mstore(add(work, 16), adrs)
                {
                    let __ite_cond_4 := eq(and(index, 1), 0)
                    if __ite_cond_4 {
                        mstore(add(work, 48), node)
                        mstore(add(work, 64), sibling)
                    }
                    if iszero(__ite_cond_4) {
                        mstore(add(work, 48), sibling)
                        mstore(add(work, 64), node)
                    }
                }
                let parent := keccak256(work, 80)
                __ret0 := parent
                leave
            }
            function internal_internal_forsTreeRoot(work, first, forsTree, tree, opening) -> __ret0 {
                let leaf := and(shr(sub(246, mul(10, tree)), first), 1023)
                let idx := or(shl(10, tree), leaf)
                mstore(add(work, 16), or(forsTree, idx))
                mstore(add(work, 48), mload(opening))
                let node := keccak256(work, 64)
                for {
                    let __forEach_idx := 0
                    let __forEach_count := 10
                    let level := 0
                } lt(__forEach_idx, __forEach_count) {
                    __forEach_idx := add(__forEach_idx, 1)
                } {
                    level := __forEach_idx
                    let parent := shr(1, idx)
                    let sibling := mload(add(add(opening, 16), mul(16, level)))
                    let next := internal_internal_nodeHash(work, or(forsTree, or(shl(32, add(level, 1)), parent)), idx, node, sibling)
                    node := next
                    idx := parent
                }
                __ret0 := node
                leave
            }
            function internal_internal_chainEnd(work, layerKey, digits, chain, opening) -> __ret0 {
                let digit := and(shr(sub(126, mul(2, chain)), digits), 3)
                let value := mload(opening)
                for {
                    let __forEach_idx := 0
                    let __forEach_count := sub(3, digit)
                    let step := 0
                } lt(__forEach_idx, __forEach_count) {
                    __forEach_idx := add(__forEach_idx, 1)
                } {
                    step := __forEach_idx
                    mstore(add(work, 16), or(or(layerKey, shl(32, chain)), add(digit, step)))
                    mstore(add(work, 48), value)
                    value := keccak256(work, 64)
                }
                __ret0 := value
                leave
            }
            function internal_internal_pathRoot(work, pathAdrs, height, leaf0, leafNode, opening) -> __ret0 {
                let node := leafNode
                let leaf := leaf0
                for {
                    let __forEach_idx := 0
                    let __forEach_count := height
                    let level := 0
                } lt(__forEach_idx, __forEach_count) {
                    __forEach_idx := add(__forEach_idx, 1)
                } {
                    level := __forEach_idx
                    let parent := shr(1, leaf)
                    let sibling := mload(add(opening, mul(16, level)))
                    let next := internal_internal_nodeHash(work, or(pathAdrs, or(shl(32, add(level, 1)), parent)), leaf, node, sibling)
                    node := next
                    leaf := parent
                }
                __ret0 := node
                leave
            }
            function internal_internal_layerRoot(work, layer, index, node, opening) -> __ret0, __ret1 {
                let list := add(work, 96)
                let height := add(8, mul(2, div(layer, 2)))
                let leaf0 := and(index, sub(shl(height, 1), 1))
                let treeAdrs := or(shl(224, layer), shl(128, shr(height, index)))
                let layerKey := or(treeAdrs, shl(64, leaf0))
                mstore(add(work, 16), or(layerKey, shl(96, 7)))
                mstore(add(work, 48), node)
                mstore(add(work, 64), mload(opening))
                let digits := shr(128, keccak256(work, 68))
                let sum := 0
                for {
                    let __forEach_idx := 0
                    let __forEach_count := 64
                    let chain := 0
                } lt(__forEach_idx, __forEach_count) {
                    __forEach_idx := add(__forEach_idx, 1)
                } {
                    chain := __forEach_idx
                    sum := add(sum, and(shr(sub(126, mul(2, chain)), digits), 3))
                    let value := internal_internal_chainEnd(work, layerKey, digits, chain, add(add(opening, 4), mul(16, chain)))
                    mstore(add(add(list, 48), mul(16, chain)), value)
                }
                mstore(add(list, 16), or(layerKey, shl(96, 1)))
                let leafNode := keccak256(list, 1072)
                let top := internal_internal_pathRoot(work, or(treeAdrs, shl(96, 2)), height, leaf0, leafNode, add(opening, 1028))
                __ret0 := top
                __ret1 := sum
                leave
            }
            function internal_internal_verify(publicKey, digest, signature_data_offset, signature_length) -> __ret0 {
                {
                    let __ite_cond_30 := iszero(eq(signature_length, 7740))
                    if __ite_cond_30 {
                        __ret0 := 0
                        leave
                    }
                    if iszero(__ite_cond_30) {
                        let work := mload(64)
                        let list := add(work, 96)
                        let sig := add(work, 1280)
                        calldatacopy(sig, signature_data_offset, signature_length)
                        mstore(work, mload(sig))
                        mstore(add(work, 16), publicKey)
                        mstore(add(work, 48), digest)
                        mstore(add(work, 80), 0)
                        let first := keccak256(work, 84)
                        mstore(add(work, 80), shl(224, 1))
                        let second := keccak256(work, 84)
                        let index0 := and(or(shl(16, first), shr(240, second)), 67108863)
                        mstore(work, publicKey)
                        mstore(list, publicKey)
                        let key := or(shl(128, shr(8, index0)), shl(64, and(index0, 255)))
                        for {
                            let __forEach_idx := 0
                            let __forEach_count := 24
                            let tree := 0
                        } lt(__forEach_idx, __forEach_count) {
                            __forEach_idx := add(__forEach_idx, 1)
                        } {
                            tree := __forEach_idx
                            let root := internal_internal_forsTreeRoot(work, first, or(key, shl(96, 3)), tree, add(add(sig, 16), mul(176, tree)))
                            mstore(add(add(list, 48), mul(16, tree)), root)
                        }
                        mstore(add(list, 16), or(key, shl(96, 4)))
                        let node := keccak256(list, 432)
                        let index := index0
                        let ok := 1
                        for {
                            let __forEach_idx := 0
                            let __forEach_count := 3
                            let layer := 0
                        } lt(__forEach_idx, __forEach_count) {
                            __forEach_idx := add(__forEach_idx, 1)
                        } {
                            layer := __forEach_idx
                            let top, sum := internal_internal_layerRoot(work, layer, index, node, add(add(sig, 4240), mul(1156, layer)))
                            if iszero(eq(sum, 128)) {
                                ok := 0
                            }
                            node := top
                            index := shr(add(8, mul(2, div(layer, 2))), index)
                        }
                        __ret0 := and(iszero(iszero(eq(ok, 1))), iszero(iszero(eq(shr(128, node), and(publicKey, 340282366920938463463374607431768211455)))))
                        leave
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
                    case 0xde12c640 {
                        /* verify() */
                        if callvalue() {
                            revert(0, 0)
                        }
                        if lt(calldatasize(), 100) {
                            revert(0, 0)
                        }
                        if lt(calldatasize(), 100) {
                            revert(0, 0)
                        }
                        let publicKey := calldataload(4)
                        let digest := calldataload(36)
                        let signature_offset := calldataload(68)
                        if lt(signature_offset, 96) {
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
                        {
                            let __ite_cond_30 := iszero(eq(signature_length, 7740))
                            if __ite_cond_30 {
                                mstore(0, 0)
                                return(0, 32)
                            }
                            if iszero(__ite_cond_30) {
                                let work := mload(64)
                                let list := add(work, 96)
                                let sig := add(work, 1280)
                                calldatacopy(sig, signature_data_offset, signature_length)
                                mstore(work, mload(sig))
                                mstore(add(work, 16), publicKey)
                                mstore(add(work, 48), digest)
                                mstore(add(work, 80), 0)
                                let first := keccak256(work, 84)
                                mstore(add(work, 80), shl(224, 1))
                                let second := keccak256(work, 84)
                                let index0 := and(or(shl(16, first), shr(240, second)), 67108863)
                                mstore(work, publicKey)
                                mstore(list, publicKey)
                                let key := or(shl(128, shr(8, index0)), shl(64, and(index0, 255)))
                                for {
                                    let __forEach_idx := 0
                                    let __forEach_count := 24
                                    let tree := 0
                                } lt(__forEach_idx, __forEach_count) {
                                    __forEach_idx := add(__forEach_idx, 1)
                                } {
                                    tree := __forEach_idx
                                    let root := internal_internal_forsTreeRoot(work, first, or(key, shl(96, 3)), tree, add(add(sig, 16), mul(176, tree)))
                                    mstore(add(add(list, 48), mul(16, tree)), root)
                                }
                                mstore(add(list, 16), or(key, shl(96, 4)))
                                let node := keccak256(list, 432)
                                let index := index0
                                let ok := 1
                                for {
                                    let __forEach_idx := 0
                                    let __forEach_count := 3
                                    let layer := 0
                                } lt(__forEach_idx, __forEach_count) {
                                    __forEach_idx := add(__forEach_idx, 1)
                                } {
                                    layer := __forEach_idx
                                    let top, sum := internal_internal_layerRoot(work, layer, index, node, add(add(sig, 4240), mul(1156, layer)))
                                    if iszero(eq(sum, 128)) {
                                        ok := 0
                                    }
                                    node := top
                                    index := shr(add(8, mul(2, div(layer, 2))), index)
                                }
                                mstore(0, and(iszero(iszero(eq(ok, 1))), iszero(iszero(eq(shr(128, node), and(publicKey, 340282366920938463463374607431768211455))))))
                                return(0, 32)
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