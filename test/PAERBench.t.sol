// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.31;

import {Test, console2} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {IPAER} from "../src/interfaces/IPAER.sol";
import {ICaveatEnforcer, IERC20Minimal} from "../src/interfaces/IExternalStandards.sol";
import {PAER} from "../src/PAER.sol";
import {ERC7710ReceiptEnforcer} from "../src/adapters/ERC7710ReceiptEnforcer.sol";
import {ERC8004ReceiptValidator} from "../src/adapters/ERC8004ReceiptValidator.sol";
import {
    MockERC20,
    PayableBurnERC20,
    MockPAERVault,
    MockDirectSwapPool,
    MockDelegationManager,
    MockERC8004ValidationRegistry,
    MockERC1271AgentGateway
} from "./PAER.t.sol";

// =============================================================================
// Baseline 1: Modular 5-Enforcer ERC-7710 Stack (No Receipt Chain)
// =============================================================================

contract CaveatAllowedTargets is ICaveatEnforcer {
    mapping(bytes32 => mapping(address => bool)) public allowed;

    function setAllowed(bytes32 delHash, address target, bool ok) external {
        allowed[delHash][target] = ok;
    }

    function beforeHook(
        bytes calldata,
        bytes calldata,
        bytes32 mode,
        bytes calldata executionCalldata,
        bytes32 delegationHash,
        address,
        address
    ) external view override {
        require(mode == bytes32(0) && executionCalldata.length >= 52, "bad mode");
        address target = address(bytes20(executionCalldata[0:20]));
        require(allowed[delegationHash][target], "target denied");
    }

    function afterHook(bytes calldata, bytes calldata, bytes32, bytes calldata, bytes32, address, address)
        external
        override
    {}
}

contract CaveatAllowedMethods is ICaveatEnforcer {
    mapping(bytes32 => mapping(bytes4 => bool)) public allowedMethod;

    function setMethod(bytes32 delHash, bytes4 sel, bool ok) external {
        allowedMethod[delHash][sel] = ok;
    }

    function beforeHook(
        bytes calldata,
        bytes calldata,
        bytes32,
        bytes calldata executionCalldata,
        bytes32 delegationHash,
        address,
        address
    ) external view override {
        require(executionCalldata.length >= 56, "no selector");
        bytes4 sel = bytes4(executionCalldata[52:56]);
        require(allowedMethod[delegationHash][sel], "method denied");
    }

    function afterHook(bytes calldata, bytes calldata, bytes32, bytes calldata, bytes32, address, address)
        external
        override
    {}
}

contract CaveatTimestampWindow is ICaveatEnforcer {
    struct Window {
        uint40 afterTs;
        uint40 untilTs;
    }
    mapping(bytes32 => Window) public windows;

    function setWindow(bytes32 delHash, uint40 afterTs, uint40 untilTs) external {
        windows[delHash] = Window(afterTs, untilTs);
    }

    function beforeHook(bytes calldata, bytes calldata, bytes32, bytes calldata, bytes32 delegationHash, address, address)
        external
        view
        override
    {
        Window memory w = windows[delegationHash];
        require(block.timestamp >= w.afterTs && block.timestamp <= w.untilTs, "expired");
    }

    function afterHook(bytes calldata, bytes calldata, bytes32, bytes calldata, bytes32, address, address)
        external
        override
    {}
}

contract CaveatERC20SpendCap is ICaveatEnforcer {
    struct CapState {
        address token;
        uint128 maxPerTx;
        uint128 maxTotal;
        uint256 spent;
    }
    mapping(bytes32 => CapState) public caps;
    uint256 internal constant TSLOT_PRE = 0x77100001;

    function initCap(bytes32 delHash, address token, uint128 maxPerTx, uint128 maxTotal, uint256 initSpent) external {
        caps[delHash] = CapState(token, maxPerTx, maxTotal, initSpent);
    }

    function beforeHook(bytes calldata, bytes calldata, bytes32, bytes calldata, bytes32 delegationHash, address delegator, address)
        external
        override
    {
        uint256 pre = IERC20Minimal(caps[delegationHash].token).balanceOf(delegator);
        assembly ("memory-safe") { tstore(TSLOT_PRE, pre) }
    }

    function afterHook(bytes calldata, bytes calldata, bytes32, bytes calldata, bytes32 delegationHash, address delegator, address)
        external
        override
    {
        uint256 pre;
        assembly ("memory-safe") {
            pre := tload(TSLOT_PRE)
            tstore(TSLOT_PRE, 0)
        }
        CapState storage c = caps[delegationHash];
        uint256 post = IERC20Minimal(c.token).balanceOf(delegator);
        uint256 drop = pre > post ? pre - post : 0;
        require(drop <= c.maxPerTx && c.spent + drop <= c.maxTotal, "cap");
        c.spent += drop;
    }
}

contract CaveatMinReturn is ICaveatEnforcer {
    mapping(bytes32 => address) public retToken;
    uint256 internal constant TSLOT_RET = 0x77100002;

    function setReturnToken(bytes32 delHash, address token) external {
        retToken[delHash] = token;
    }

    function beforeHook(bytes calldata, bytes calldata, bytes32, bytes calldata, bytes32 delegationHash, address delegator, address)
        external
        override
    {
        uint256 pre = IERC20Minimal(retToken[delegationHash]).balanceOf(delegator);
        assembly ("memory-safe") { tstore(TSLOT_RET, pre) }
    }

    function afterHook(bytes calldata terms, bytes calldata, bytes32, bytes calldata, bytes32 delegationHash, address delegator, address)
        external
        override
    {
        uint256 pre;
        assembly ("memory-safe") {
            pre := tload(TSLOT_RET)
            tstore(TSLOT_RET, 0)
        }
        uint256 minOut = abi.decode(terms, (uint256));
        uint256 post = IERC20Minimal(retToken[delegationHash]).balanceOf(delegator);
        require(post >= pre + minOut, "slippage");
    }
}

contract BenchmarkMultiCaveatManager {
    uint256 internal constant R1_N =
        0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    uint256 internal constant R1_HALF_N =
        0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8;

    mapping(bytes32 => uint256) public qxOf;
    mapping(bytes32 => uint256) public qyOf;
    mapping(bytes32 => uint64)  public nonceOf;

    function registerDelegationKey(bytes32 delHash, uint256 qx, uint256 qy, uint64 initNonce) external {
        qxOf[delHash] = qx;
        qyOf[delHash] = qy;
        nonceOf[delHash] = initNonce;
    }

    function redeemChain(
        ICaveatEnforcer[] calldata enforcers,
        bytes[] calldata termsList,
        bytes calldata executionCalldata,
        bytes32 delegationHash,
        address delegator,
        bytes calldata p256Sig
    ) external returns (bytes memory out) {
        require(p256Sig.length == 64 && enforcers.length == termsList.length, "bad args");
        uint64 nextNonce = nonceOf[delegationHash] + 1;
        nonceOf[delegationHash] = nextNonce;

        bytes32 dig = keccak256(abi.encode(block.chainid, address(this), delegationHash, nextNonce, keccak256(executionCalldata)));
        uint256 r = uint256(bytes32(p256Sig[0:32]));
        uint256 s = uint256(bytes32(p256Sig[32:64]));
        require(r > 0 && r < R1_N && s > 0 && s <= R1_HALF_N, "bad s");
        uint256 qx = qxOf[delegationHash];
        uint256 qy = qyOf[delegationHash];
        bool sigOk;
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, dig)
            mstore(add(p, 0x20), r)
            mstore(add(p, 0x40), s)
            mstore(add(p, 0x60), qx)
            mstore(add(p, 0x80), qy)
            let cOk := staticcall(gas(), 0x100, p, 0xa0, p, 0x20)
            sigOk := and(cOk, and(eq(returndatasize(), 0x20), eq(mload(p), 1)))
        }
        require(sigOk, "bad sig");

        uint256 n = enforcers.length;
        for (uint256 i = 0; i < n; ++i) {
            enforcers[i].beforeHook(termsList[i], "", bytes32(0), executionCalldata, delegationHash, delegator, msg.sender);
        }

        address target = address(bytes20(executionCalldata[0:20]));
        uint256 val = uint256(bytes32(executionCalldata[20:52]));
        out = MockPAERVault(payable(delegator)).executeFromDelegationManager(target, val, executionCalldata[52:]);

        for (uint256 i = 0; i < n; ++i) {
            enforcers[i].afterHook(termsList[i], "", bytes32(0), executionCalldata, delegationHash, delegator, msg.sender);
        }
    }
}

// =============================================================================
// Baseline 2: Naive O(M) Persistent Per-Action Receipt Registry
// =============================================================================

contract BenchmarkNaivePerReceiptRegistry {
    uint256 internal constant R1_N =
        0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    uint256 internal constant R1_HALF_N =
        0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8;

    struct StoredReceipt {
        bytes32 mandateId;
        uint64  seq;
        uint64  spend;
        uint64  timestamp;
        uint8   status;
        bytes32 intentHash;
        bytes32 deltaHash;
        bytes32 daCommitment;
    }

    mapping(bytes32 => uint256) public qxOf;
    mapping(bytes32 => uint256) public qyOf;
    mapping(bytes32 => uint64)  public latestSeq;
    mapping(bytes32 => StoredReceipt) public receipts;

    event NaiveReceiptStored(bytes32 indexed uid, bytes32 indexed mandateId, uint64 seq);

    function enroll(bytes32 mandateId, uint256 qx, uint256 qy, uint64 initSeq) external {
        qxOf[mandateId] = qx;
        qyOf[mandateId] = qy;
        latestSeq[mandateId] = initSeq;
    }

    function recordReceipt(
        IPAER.ExecutionReceipt calldata rcpt,
        bytes calldata sig
    ) external returns (bytes32 uid) {
        uint64 next = latestSeq[rcpt.mandateId] + 1;
        require(rcpt.seq == next && sig.length == 64, "bad seq");
        latestSeq[rcpt.mandateId] = next;

        bytes32 dig = keccak256(
            abi.encode(
                block.chainid,
                address(this),
                rcpt.mandateId,
                rcpt.seq,
                rcpt.intentHash,
                rcpt.deltaHash,
                rcpt.quantizedSpend,
                rcpt.outcomeStatus,
                rcpt.daCommitment
            )
        );
        uint256 r = uint256(bytes32(sig[0:32]));
        uint256 s = uint256(bytes32(sig[32:64]));
        require(r > 0 && r < R1_N && s > 0 && s <= R1_HALF_N, "bad s");
        uint256 qx = qxOf[rcpt.mandateId];
        uint256 qy = qyOf[rcpt.mandateId];
        bool ok;
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, dig)
            mstore(add(p, 0x20), r)
            mstore(add(p, 0x40), s)
            mstore(add(p, 0x60), qx)
            mstore(add(p, 0x80), qy)
            let cOk := staticcall(gas(), 0x100, p, 0xa0, p, 0x20)
            ok := and(cOk, and(eq(returndatasize(), 0x20), eq(mload(p), 1)))
        }
        require(ok, "bad sig");

        uid = keccak256(abi.encodePacked(rcpt.mandateId, rcpt.seq, dig));
        receipts[uid] = StoredReceipt({
            mandateId: rcpt.mandateId,
            seq: rcpt.seq,
            spend: rcpt.quantizedSpend,
            timestamp: uint64(block.timestamp),
            status: rcpt.outcomeStatus,
            intentHash: rcpt.intentHash,
            deltaHash: rcpt.deltaHash,
            daCommitment: rcpt.daCommitment
        });
        emit NaiveReceiptStored(uid, rcpt.mandateId, rcpt.seq);
    }
}

contract BenchmarkMinimalO1RollingHead {
    mapping(bytes32 => bytes32) public headOf;

    event MinimalHeadUpdated(bytes32 indexed mandateId, bytes32 newHead);

    function initHead(bytes32 mandateId, bytes32 h0) external {
        headOf[mandateId] = h0;
    }

    function stepHead(bytes32 mandateId, bytes32 payloadDigest) external returns (bytes32 h) {
        h = keccak256(abi.encodePacked(headOf[mandateId], payloadDigest));
        headOf[mandateId] = h;
        emit MinimalHeadUpdated(mandateId, h);
    }
}

contract InternalPolicyProofMeter {
    function measureVerifyCapability(
        IPAER paer,
        bytes32 root,
        uint256 mask,
        IPAER.PolicyLeaf calldata leaf,
        bytes32[] calldata proof
    ) external view returns (uint256 internalGas) {
        uint256 g0 = gasleft();
        bool ok = paer.verifyPolicyCapability(root, mask, leaf, proof);
        internalGas = g0 - gasleft();
        require(ok, "capability proof failed");
    }
}

// =============================================================================
// PAERBench — 22 Isolated Cold-Storage Post-Fusaka (`osaka`) L1 Gas Benchmarks
// =============================================================================

contract PAERBench is Test {
    uint256 internal constant R1_N =
        0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    uint256 internal constant R1_HALF_N =
        0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8;
    uint256 internal constant K1_N =
        0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
    uint256 internal constant K1_HALF_N =
        0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    uint16 internal constant STD_LOCKS = 0xC000;

    // Distinct private keys per isolated benchmark
    uint256 internal constant PK_R1_FRESH_REG  = 0xE001;
    uint256 internal constant PK_R1_ATT_PARENT = 0xE002;
    uint256 internal constant PK_R1_ATT_CHILD  = 0xE003;
    uint256 internal constant PK_R1_SYNC_SWAP  = 0xE004;
    uint256 internal constant PK_K1_SYNC_ETH   = 0xE005;
    uint256 internal constant PK_R1_ROOT_CHILD = 0xE006;
    uint256 internal constant PK_R1_EXEC_CHILD = 0xE007;
    uint256 internal constant PK_K1_ASYNC      = 0xE008;
    uint256 internal constant PK_R1_ASYNC      = 0xE009;
    uint256 internal constant PK_R1_SHA        = 0xE00A;
    uint256 internal constant PK_R1_COSIG      = 0xE00B;
    uint256 internal constant PK_K1_FACIL      = 0xE00C;
    uint256 internal constant PK_R1_BLOB       = 0xE00D;
    uint256 internal constant PK_R1_BATCH16    = 0xE00E;
    uint256 internal constant PK_R1_BATCH64    = 0xE00F;
    uint256 internal constant PK_K1_BATCH64    = 0xE010;
    uint256 internal constant PK_R1_EQUIV      = 0xE011;
    uint256 internal constant PK_R1_ROT_OLD    = 0xE012;
    uint256 internal constant PK_R1_ROT_NEW    = 0xE013;
    uint256 internal constant PK_R1_7710       = 0xE014;
    uint256 internal constant PK_R1_7710_BASE  = 0xE015;
    uint256 internal constant PK_R1_NAIVE_OM   = 0xE016;
    uint256 internal constant PK_R1_8004_PASS  = 0xE017;
    uint256 internal constant PK_R1_8004_FAIL  = 0xE018;

    uint256 internal gw1 = 0xF101;
    uint256 internal gw2 = 0xF102;
    uint256 internal gw3 = 0xF103;

    PAER                          internal paer;
    MockDelegationManager         internal delMgr;
    MockPAERVault                 internal vault;
    MockPAERVault                 internal baseVault;
    PayableBurnERC20              internal usdc;
    MockERC20                     internal weth;
    MockDirectSwapPool            internal swapPool;
    ERC7710ReceiptEnforcer        internal enforcer7710;
    MockERC8004ValidationRegistry internal reg8004;
    ERC8004ReceiptValidator       internal validator8004;
    MockERC1271AgentGateway       internal gw1271;
    InternalPolicyProofMeter      internal proofMeter;

    // Baselines
    BenchmarkMultiCaveatManager   internal multiMgr;
    CaveatAllowedTargets          internal cavTargets;
    CaveatAllowedMethods          internal cavMethods;
    CaveatTimestampWindow         internal cavWindow;
    CaveatERC20SpendCap           internal cavSpend;
    CaveatMinReturn               internal cavReturn;
    BenchmarkNaivePerReceiptRegistry internal naiveReg;
    BenchmarkMinimalO1RollingHead    internal minO1Reg;

    address internal principalEOA;
    address internal supplierEOA;
    address internal facilEOA;

    IPAER.PolicyLeaf[] internal fourLeaves;
    bytes32            internal fourRoot;

    // Pre-registered mandate IDs for cold-storage isolation
    bytes32 internal idAttParent;
    bytes32 internal idSyncSwap;
    bytes32 internal idK1SyncEth;
    bytes32 internal idRootForChild;
    bytes32 internal idChildExec;
    bytes32 internal idK1Async;
    bytes32 internal idR1Async;
    bytes32 internal idR1Sha;
    bytes32 internal idR1CoSig;
    bytes32 internal idR1Blob;
    bytes32 internal id1271Async;
    bytes32 internal idR1Batch16;
    bytes32 internal idR1Batch64;
    bytes32 internal idK1Batch64;
    bytes32 internal idR1Equiv;
    bytes32 internal idR1RotOld;
    bytes32 internal idR17710;
    bytes32 internal idR18004Pass;
    bytes32 internal idR18004Fail;

    bytes32 internal baseDelHash = keccak256("BASE-7710-DEL");
    bytes32 internal naiveMandateId = keccak256("NAIVE-OM-MANDATE");

    function setUp() public {
        vm.warp(1_760_000_000);
        _sortGwKeys();

        paer          = new PAER();
        delMgr        = new MockDelegationManager();
        vault         = new MockPAERVault(address(paer), address(delMgr));
        multiMgr      = new BenchmarkMultiCaveatManager();
        baseVault     = new MockPAERVault(address(paer), address(multiMgr));
        usdc          = new PayableBurnERC20("USD Coin", 6);
        weth          = new MockERC20("Wrapped Ether", 18);
        swapPool      = new MockDirectSwapPool(paer);
        usdc.setPool(address(swapPool), true);

        enforcer7710  = new ERC7710ReceiptEnforcer(paer, address(delMgr));
        vault.authorizeEnforcer(address(enforcer7710), true);

        reg8004       = new MockERC8004ValidationRegistry();
        validator8004 = new ERC8004ReceiptValidator(paer, reg8004, 2, 2_500, 100);
        gw1271        = new MockERC1271AgentGateway(vm.addr(gw1), vm.addr(gw2), vm.addr(gw3));
        proofMeter    = new InternalPolicyProofMeter();

        principalEOA  = makeAddr("benchPrincipal");
        supplierEOA   = makeAddr("benchSupplier");
        facilEOA      = vm.addr(PK_K1_FACIL);

        usdc.mint(address(vault), 50_000_000e6);
        usdc.mint(address(baseVault), 50_000_000e6);
        // Pre-warm WETH slot on both vaults to reflect realistic steady-state portfolio rebalancing
        weth.mint(address(vault), 1 ether);
        weth.mint(address(baseVault), 1 ether);
        weth.mint(supplierEOA, 1);
        usdc.mint(supplierEOA, 1e6);
        vm.deal(address(vault), 100 ether);
        vm.deal(supplierEOA, 1 ether);

        _initFourLeafPolicy();
        IPAER.MandateGuard memory g = _guard(1_000, 100_000);

        idAttParent    = _regR1(PK_R1_ATT_PARENT, 6, STD_LOCKS, g, bytes32("B-ATTP"));
        idSyncSwap     = _regR1(PK_R1_SYNC_SWAP,  6, STD_LOCKS, g, bytes32("B-SWAP"));
        idK1SyncEth    = paer.registerMandate(
            0x01, 15, STD_LOCKS, abi.encodePacked(vm.addr(PK_K1_SYNC_ETH)), principalEOA, address(vault), address(0), fourRoot, 0x0f, g, bytes32("B-ETH")
        );
        idRootForChild = _regR1(PK_R1_ROOT_CHILD, 6, STD_LOCKS, g, bytes32("B-RCHD"));

        IPAER.AttenuateParams memory pCh = IPAER.AttenuateParams({
            parentMandateId: idRootForChild,
            childAlg: 0x02,
            childCfgFlags: STD_LOCKS,
            childPkEncoded: _pubR1(PK_R1_EXEC_CHILD),
            childCounterparty: address(0),
            childLeafMask: 0x03,
            childGuard: _guard(500, 10_000),
            salt: bytes32("B-CHLD")
        });
        idChildExec = paer.attenuateMandate(pCh, _signAtt(PK_R1_ROOT_CHILD, 0, pCh));

        idK1Async = paer.registerMandate(
            0x01, 6, STD_LOCKS, abi.encodePacked(vm.addr(PK_K1_ASYNC)), principalEOA, address(vault), address(0), fourRoot, 0x0f, g, bytes32("B-K1A")
        );
        idR1Async = _regR1(PK_R1_ASYNC, 6, STD_LOCKS, g, bytes32("B-R1A"));
        idR1Sha   = _regR1(PK_R1_SHA,   6, 0xC001,    g, bytes32("B-SHA"));
        idR1CoSig = paer.registerMandate(
            0x02, 6, 0xE000, _pubR1(PK_R1_COSIG), principalEOA, address(vault), facilEOA, fourRoot, 0x0f, g, bytes32("B-COSIG")
        );
        idR1Blob  = _regR1(PK_R1_BLOB, 6, STD_LOCKS, g, bytes32("B-BLOB"));
        id1271Async = paer.registerMandate(
            0x03, 6, STD_LOCKS, abi.encodePacked(address(gw1271)), principalEOA, address(vault), address(0), fourRoot, 0x0f, g, bytes32("B-1271")
        );
        idR1Batch16 = _regR1(PK_R1_BATCH16, 6, STD_LOCKS, g, bytes32("B-B16"));
        idR1Batch64 = _regR1(PK_R1_BATCH64, 6, STD_LOCKS, g, bytes32("B-B64"));
        idK1Batch64 = paer.registerMandate(
            0x01, 6, STD_LOCKS, abi.encodePacked(vm.addr(PK_K1_BATCH64)), principalEOA, address(vault), address(0), fourRoot, 0x0f, g, bytes32("B-KB64")
        );
        idR1Equiv  = _regR1(PK_R1_EQUIV,   6, STD_LOCKS, g, bytes32("B-EQV"));
        idR1RotOld = _regR1(PK_R1_ROT_OLD, 6, STD_LOCKS, g, bytes32("B-ROTO"));
        idR17710   = _regR1(PK_R1_7710,    6, STD_LOCKS, g, bytes32("B-7710"));

        // Seed 2 clean receipts on idR18004Pass and 2 breach receipts on idR18004Fail
        IPAER.MandateGuard memory g8004 = _guard(500, 10_000);
        g8004.maxBreaches = 10;
        idR18004Pass = _regR1(PK_R1_8004_PASS, 6, STD_LOCKS, g8004, bytes32("B-8004P"));
        bytes32 pHead = _genesisHead(idR18004Pass);
        for (uint64 s = 1; s <= 2; ++s) {
            IPAER.ExecutionReceipt memory r = _mkRcpt(idR18004Pass, s, pHead, 20, 0x03, 0x02, sha256("p"));
            paer.anchorReceipt(r, pHead, _signP256(PK_R1_8004_PASS, _rcptDig(r), false), "", "");
            pHead = bytes32(bytes12(r.receiptHead));
        }

        idR18004Fail = _regR1(PK_R1_8004_FAIL, 6, STD_LOCKS, g8004, bytes32("B-8004F"));
        bytes32 fHead = _genesisHead(idR18004Fail);
        for (uint64 s = 1; s <= 2; ++s) {
            IPAER.ExecutionReceipt memory r = _mkRcpt(idR18004Fail, s, fHead, 0, 0x02, 0x00, bytes32(0));
            paer.anchorReceipt(r, fHead, _signP256(PK_R1_8004_FAIL, _rcptDig(r), false), "", "");
            fHead = bytes32(bytes12(r.receiptHead));
        }
        vm.startPrank(principalEOA);
        validator8004.configureLineageAgent(idR18004Pass, 77, address(this));
        validator8004.configureLineageAgent(idR18004Fail, 78, address(0));
        vm.stopPrank();

        // Initialize Baseline 1 (5 external ERC-7710 caveat contracts with pre-initialized non-zero slots)
        cavTargets = new CaveatAllowedTargets();
        cavMethods = new CaveatAllowedMethods();
        cavWindow  = new CaveatTimestampWindow();
        cavSpend   = new CaveatERC20SpendCap();
        cavReturn  = new CaveatMinReturn();

        cavTargets.setAllowed(baseDelHash, address(swapPool), true);
        cavMethods.setMethod(baseDelHash, MockDirectSwapPool.swapExact.selector, true);
        cavWindow.setWindow(baseDelHash, uint40(block.timestamp), uint40(block.timestamp + 30 days));
        cavSpend.initCap(baseDelHash, address(usdc), 1_000e6, 100_000e6, 1e6);
        cavReturn.setReturnToken(baseDelHash, address(weth));
        (uint256 bqx, uint256 bqy) = vm.publicKeyP256(PK_R1_7710_BASE);
        multiMgr.registerDelegationKey(baseDelHash, bqx, bqy, 1);

        // Initialize Baseline 2 (Naive O(M) per-action receipt registry with non-zero latestSeq)
        naiveReg = new BenchmarkNaivePerReceiptRegistry();
        (uint256 nqx, uint256 nqy) = vm.publicKeyP256(PK_R1_NAIVE_OM);
        naiveReg.enroll(naiveMandateId, nqx, nqy, 1);

        minO1Reg = new BenchmarkMinimalO1RollingHead();
        minO1Reg.initHead(naiveMandateId, keccak256("MIN-O1-GENESIS"));
    }

    // =========================================================================
    // 22 Isolated Cold-Storage L1 Benchmarks
    // =========================================================================

    function test_Bench_01_RegisterMandate_R1() public {
        bytes memory cd = abi.encodeCall(
            PAER.registerMandate,
            (
                0x02,
                6,
                STD_LOCKS,
                _pubR1(PK_R1_FRESH_REG),
                principalEOA,
                address(vault),
                address(0),
                fourRoot,
                0x0f,
                _guard(1_000, 100_000),
                bytes32("FRESH-REG")
            )
        );
        _measureAndLog("01 registerMandate (0x02 secp256r1)", address(paer), cd, 1);
    }

    function test_Bench_02_AttenuateMandate_Child_R1() public {
        IPAER.AttenuateParams memory p = IPAER.AttenuateParams({
            parentMandateId: idAttParent,
            childAlg: 0x02,
            childCfgFlags: STD_LOCKS,
            childPkEncoded: _pubR1(PK_R1_ATT_CHILD),
            childCounterparty: address(0),
            childLeafMask: 0x03,
            childGuard: _guard(500, 10_000),
            salt: bytes32("FRESH-ATT")
        });
        bytes memory cd = abi.encodeCall(PAER.attenuateMandate, (p, _signAtt(PK_R1_ATT_PARENT, 0, p)));
        _measureAndLog("02 attenuateMandate (depth-1 child 0x02)", address(paer), cd, 1);
    }

    function test_Bench_03_ExecuteWithReceipt_R1_ERC20Swap() public {
        bytes memory swapData = abi.encodeCall(
            MockDirectSwapPool.swapExact, (address(vault), usdc, weth, 200e6, 0.10 ether)
        );
        IPAER.ActionIntent memory intent = IPAER.ActionIntent({
            mandateId: idSyncSwap,
            seq: 1,
            prevReceiptHead: _genesisHead(idSyncSwap),
            intentHash: keccak256("swap-intent"),
            target: address(swapPool),
            callValue: 0,
            calldataHash: keccak256(swapData),
            maxRawOutflow: 200e6,
            minRawReturn: 0.095 ether,
            daMode: 0x02,
            daCommitment: sha256("cid-swap")
        });
        bytes memory cd = abi.encodeCall(
            PAER.executeWithReceipt,
            (
                intent,
                _leaf4(0),
                _proof4(0),
                swapData,
                _signP256(PK_R1_SYNC_SWAP, _intentDig(intent), false),
                "",
                ""
            )
        );
        _measureAndLog("03 executeWithReceipt (0x02 P-256 + TSTORE DEX swap)", address(paer), cd, 1);
    }

    function test_Bench_04_ExecuteWithReceipt_K1_NativeETH() public {
        IPAER.ActionIntent memory intent = IPAER.ActionIntent({
            mandateId: idK1SyncEth,
            seq: 1,
            prevReceiptHead: _genesisHead(idK1SyncEth),
            intentHash: keccak256("eth-pay"),
            target: supplierEOA,
            callValue: 0.05 ether,
            calldataHash: keccak256(""),
            maxRawOutflow: 0.05 ether,
            minRawReturn: 0,
            daMode: 0x00,
            daCommitment: bytes32(0)
        });
        bytes memory cd = abi.encodeCall(
            PAER.executeWithReceipt,
            (
                intent,
                _leaf4(2),
                _proof4(2),
                "",
                _signK1(PK_K1_SYNC_ETH, _intentDig(intent)),
                "",
                ""
            )
        );
        _measureAndLog("04 executeWithReceipt (0x01 k1 + native ETH)", address(paer), cd, 1);
    }

    function test_Bench_05_ExecuteWithReceipt_ChildSubAgent_RootBudgetSync() public {
        bytes memory xferData = abi.encodeCall(IERC20Minimal.transfer, (supplierEOA, 150e6));
        IPAER.ActionIntent memory intent = IPAER.ActionIntent({
            mandateId: idChildExec,
            seq: 1,
            prevReceiptHead: _genesisHead(idChildExec),
            intentHash: keccak256("child-xfer"),
            target: address(usdc),
            callValue: 0,
            calldataHash: keccak256(xferData),
            maxRawOutflow: 150e6,
            minRawReturn: 0,
            daMode: 0x02,
            daCommitment: sha256("cid-child")
        });
        bytes memory cd = abi.encodeCall(
            PAER.executeWithReceipt,
            (
                intent,
                _leaf4(1),
                _proof4(1),
                xferData,
                _signP256(PK_R1_EXEC_CHILD, _intentDig(intent), false),
                "",
                ""
            )
        );
        _measureAndLog("05 executeWithReceipt (depth-1 child + root sync)", address(paer), cd, 1);
    }

    function test_Bench_06_AnchorReceipt_K1_DA02() public {
        bytes32 h0 = _genesisHead(idK1Async);
        IPAER.ExecutionReceipt memory r = _mkRcpt(idK1Async, 1, h0, 25, 0x03, 0x02, sha256("cid-k1"));
        bytes memory cd = abi.encodeCall(PAER.anchorReceipt, (r, h0, _signK1(PK_K1_ASYNC, _rcptDig(r)), "", ""));
        _measureAndLog("06 anchorReceipt (0x01 secp256k1, DA 0x02)", address(paer), cd, 1);
    }

    function test_Bench_07_AnchorReceipt_R1_EIP7951_DA02() public {
        bytes32 h0 = _genesisHead(idR1Async);
        IPAER.ExecutionReceipt memory r = _mkRcpt(idR1Async, 1, h0, 25, 0x03, 0x02, sha256("cid-r1"));
        bytes memory cd = abi.encodeCall(
            PAER.anchorReceipt, (r, h0, _signP256(PK_R1_ASYNC, _rcptDig(r), false), "", "")
        );
        _measureAndLog("07 anchorReceipt (0x02 secp256r1 EIP-7951, DA 0x02)", address(paer), cd, 1);
    }

    function test_Bench_08_AnchorReceipt_R1_Sha256Wrapper() public {
        bytes32 h0 = _genesisHead(idR1Sha);
        IPAER.ExecutionReceipt memory r = _mkRcpt(idR1Sha, 1, h0, 25, 0x03, 0x02, sha256("cid-sha"));
        bytes memory cd = abi.encodeCall(
            PAER.anchorReceipt, (r, h0, _signP256(PK_R1_SHA, _rcptDig(r), true), "", "")
        );
        _measureAndLog("08 anchorReceipt (0x02 secp256r1 + SHA-256)", address(paer), cd, 1);
    }

    function test_Bench_09_AnchorReceipt_R1_BilateralCoSig() public {
        bytes32 h0 = _genesisHead(idR1CoSig);
        IPAER.ExecutionReceipt memory r = _mkRcpt(idR1CoSig, 1, h0, 25, 0x03, 0x02, sha256("cid-x402"));
        bytes32 dig = _rcptDig(r);
        bytes memory cd = abi.encodeCall(
            PAER.anchorReceipt,
            (r, h0, _signP256(PK_R1_COSIG, dig, false), _signK1(PK_K1_FACIL, dig), "")
        );
        _measureAndLog("09 anchorReceipt (0x02 P-256 + x402 k1 co-sig)", address(paer), cd, 1);
    }

    function test_Bench_10_AnchorReceipt_R1_DA03_EIP4844Blob() public {
        bytes32 vB = bytes32(uint256(0x01) << 248 | uint256(uint248(uint256(sha256("peerdas-paer")))));
        bytes32[] memory blobs = new bytes32[](1);
        blobs[0] = vB;
        vm.blobhashes(blobs);

        bytes32 h0 = _genesisHead(idR1Blob);
        IPAER.ExecutionReceipt memory r = _mkRcpt(idR1Blob, 1, h0, 25, 0x03, 0x03, bytes32(0));
        bytes memory cd = abi.encodeCall(
            PAER.anchorReceipt,
            (r, h0, _signP256(PK_R1_BLOB, _rcptDig(r), false), "", abi.encodePacked(uint8(0), uint32(1024)))
        );
        _measureAndLog("10 anchorReceipt (0x02 P-256, DA 0x03 EIP-4844 Blob)", address(paer), cd, 1);
    }

    function test_Bench_11_AnchorReceipt_ERC1271_2of3() public {
        bytes32 h0 = _genesisHead(id1271Async);
        IPAER.ExecutionReceipt memory r = _mkRcpt(id1271Async, 1, h0, 25, 0x03, 0x02, sha256("cid-1271"));
        bytes32 dig = _rcptDig(r);
        bytes memory sig1271 = abi.encodePacked(_signK1(gw1, dig), _signK1(gw2, dig));
        bytes memory cd = abi.encodeCall(PAER.anchorReceipt, (r, h0, sig1271, "", ""));
        _measureAndLog("11 anchorReceipt (0x03 ERC-1271 2-of-3)", address(paer), cd, 1);
    }

    function test_Bench_12_AnchorReceiptBatch_16_R1() public {
        bytes32 h0 = _genesisHead(idR1Batch16);
        (IPAER.ExecutionReceipt[] memory rs, bytes[] memory sigs, bytes[] memory cp, bytes[] memory aux) =
            _buildBatchR1(idR1Batch16, PK_R1_BATCH16, h0, 16);
        bytes memory cd = abi.encodeCall(PAER.anchorReceiptBatch, (rs, h0, sigs, cp, aux));
        _measureAndLog("12 anchorReceiptBatch (m=16, 0x02 secp256r1)", address(paer), cd, 16);
    }

    function test_Bench_13_AnchorReceiptBatch_64_R1() public {
        bytes32 h0 = _genesisHead(idR1Batch64);
        (IPAER.ExecutionReceipt[] memory rs, bytes[] memory sigs, bytes[] memory cp, bytes[] memory aux) =
            _buildBatchR1(idR1Batch64, PK_R1_BATCH64, h0, 64);
        bytes memory cd = abi.encodeCall(PAER.anchorReceiptBatch, (rs, h0, sigs, cp, aux));
        _measureAndLog("13 anchorReceiptBatch (m=64, 0x02 secp256r1)", address(paer), cd, 64);
    }

    function test_Bench_14_AnchorReceiptBatch_64_K1() public {
        bytes32 h0 = _genesisHead(idK1Batch64);
        IPAER.ExecutionReceipt[] memory rs = new IPAER.ExecutionReceipt[](64);
        bytes[] memory sigs = new bytes[](64);
        bytes[] memory cp = new bytes[](0);
        bytes[] memory aux = new bytes[](64);
        bytes32 prev = h0;
        for (uint256 i = 0; i < 64; ++i) {
            rs[i] = _mkRcpt(idK1Batch64, uint64(i + 1), prev, 10, 0x03, 0x02, sha256(abi.encodePacked("k", i)));
            sigs[i] = _signK1(PK_K1_BATCH64, _rcptDig(rs[i]));
            aux[i] = "";
            prev = bytes32(bytes12(rs[i].receiptHead));
        }
        bytes memory cd = abi.encodeCall(PAER.anchorReceiptBatch, (rs, h0, sigs, cp, aux));
        _measureAndLog("14 anchorReceiptBatch (m=64, 0x01 secp256k1)", address(paer), cd, 64);
    }

    function test_Bench_15_ChallengeReceiptEquivocation_R1() public {
        bytes32 h0 = _genesisHead(idR1Equiv);
        IPAER.ExecutionReceipt memory rA = _mkRcpt(idR1Equiv, 1, h0, 20, 0x03, 0x02, sha256("view-a"));
        IPAER.ExecutionReceipt memory rB = _mkRcpt(idR1Equiv, 1, h0, 95, 0x03, 0x02, sha256("view-b"));
        bytes memory cd = abi.encodeCall(
            PAER.challengeReceiptEquivocation,
            (
                rA,
                _signP256(PK_R1_EQUIV, _rcptDig(rA), false),
                rB,
                _signP256(PK_R1_EQUIV, _rcptDig(rB), false)
            )
        );
        _measureAndLog("15 challengeReceiptEquivocation (2x 0x100 + slash)", address(paer), cd, 1);
    }

    function test_Bench_16_RotateAgentKey_DualSig_R1() public {
        bytes memory newPk = _pubR1(PK_R1_ROT_NEW);
        bytes32 salt = bytes32("BENCH-ROT");
        bytes32 sh = keccak256(
            abi.encode(paer.KEY_ROTATION_TYPEHASH(), idR1RotOld, uint64(0), uint8(0x02), false, keccak256(newPk), salt)
        );
        bytes32 dig = keccak256(abi.encodePacked(hex"1901", paer.domainSeparator(), sh));
        bytes memory dual = abi.encode(
            _signP256(PK_R1_ROT_OLD, dig, false),
            _signP256(PK_R1_ROT_NEW, dig, false)
        );
        bytes memory cd = abi.encodeCall(PAER.rotateAgentKey, (idR1RotOld, 0x02, false, newPk, salt, dual));
        _measureAndLog("16 rotateAgentKey (dual-sig 0x02)", address(paer), cd, 1);
    }

    function test_Bench_17_ERC7710_PAER_SingleEnforcerSwap() public {
        bytes memory innerSwap = abi.encodeCall(
            MockDirectSwapPool.swapExact, (address(vault), usdc, weth, 200e6, 0.10 ether)
        );
        bytes memory execCd = abi.encodePacked(address(swapPool), uint256(0), innerSwap);
        IPAER.ActionIntent memory intent = IPAER.ActionIntent({
            mandateId: idR17710,
            seq: 1,
            prevReceiptHead: _genesisHead(idR17710),
            intentHash: keccak256("7710-paer-swap"),
            target: address(swapPool),
            callValue: 0,
            calldataHash: keccak256(innerSwap),
            maxRawOutflow: 200e6,
            minRawReturn: 0.095 ether,
            daMode: 0x02,
            daCommitment: sha256("cid-7710")
        });
        bytes memory terms = abi.encode(paer.rotationRootOf(idR17710));
        ERC7710ReceiptEnforcer.CompactIntent memory ci = ERC7710ReceiptEnforcer.CompactIntent({
            mandateId: intent.mandateId,
            seq: intent.seq,
            prevReceiptHead: intent.prevReceiptHead,
            intentHash: intent.intentHash,
            maxRawOutflow: intent.maxRawOutflow,
            minRawReturn: intent.minRawReturn,
            daMode: intent.daMode,
            daCommitment: intent.daCommitment
        });
        bytes memory args  = abi.encode(
            ci,
            _leaf4(0),
            _proof4(0),
            _signP256(PK_R1_7710, _intentDig(intent), false)
        );
        bytes memory cd = abi.encodeCall(
            MockDelegationManager.redeemSingle,
            (ICaveatEnforcer(enforcer7710), terms, args, bytes32(0), execCd, keccak256("del-paer"), address(vault))
        );
        _measureAndLog("17 ERC7710 + PAER (1 enforcer + chained receipt)", address(delMgr), cd, 1);
    }

    function test_Bench_18_Baseline_ERC7710_FiveExternalEnforcersSwap() public {
        bytes memory innerSwap = abi.encodeCall(
            MockDirectSwapPool.swapExact, (address(baseVault), usdc, weth, 200e6, 0.10 ether)
        );
        bytes memory execCd = abi.encodePacked(address(swapPool), uint256(0), innerSwap);

        ICaveatEnforcer[] memory enfs = new ICaveatEnforcer[](5);
        enfs[0] = cavTargets;
        enfs[1] = cavMethods;
        enfs[2] = cavWindow;
        enfs[3] = cavSpend;
        enfs[4] = cavReturn;

        bytes[] memory termsList = new bytes[](5);
        termsList[0] = "";
        termsList[1] = "";
        termsList[2] = "";
        termsList[3] = "";
        termsList[4] = abi.encode(uint256(0.095 ether));

        bytes32 dig = keccak256(abi.encode(block.chainid, address(multiMgr), baseDelHash, uint64(2), keccak256(execCd)));
        bytes memory sig = _signP256(PK_R1_7710_BASE, dig, false);

        bytes memory cd = abi.encodeCall(
            BenchmarkMultiCaveatManager.redeemChain,
            (enfs, termsList, execCd, baseDelHash, address(baseVault), sig)
        );
        _measureAndLog("18 Baseline ERC-7710 (5 external caveat contracts)", address(multiMgr), cd, 1);
    }

    function test_Bench_19_Baseline_NaiveOM_PerActionReceiptAnchor() public {
        IPAER.ExecutionReceipt memory r = _mkRcpt(
            naiveMandateId, 2, bytes32(0), 25, 0x03, 0x02, sha256("cid-naive")
        );
        bytes32 dig = keccak256(
            abi.encode(
                block.chainid,
                address(naiveReg),
                r.mandateId,
                r.seq,
                r.intentHash,
                r.deltaHash,
                r.quantizedSpend,
                r.outcomeStatus,
                r.daCommitment
            )
        );
        bytes memory cd = abi.encodeCall(
            BenchmarkNaivePerReceiptRegistry.recordReceipt,
            (r, _signP256(PK_R1_NAIVE_OM, dig, false))
        );
        _measureAndLog("19 Baseline Naive O(M) Per-Receipt Registry", address(naiveReg), cd, 1);
    }

    function test_Bench_20_ERC8004_SubmitCheckpointValidation() public {
        bytes memory cd = abi.encodeCall(
            ERC8004ReceiptValidator.submitCheckpointValidation,
            (idR18004Pass, 77, keccak256("8004-req-pass"), "ipfs://paer-ckpt-1", "paer-v1")
        );
        _measureAndLog("20 ERC8004ReceiptValidator.submitCheckpointValidation", address(validator8004), cd, 2);
    }

    function test_Bench_21_ERC8004_SettleFailedCheckpoint() public {
        bytes memory cd = abi.encodeCall(
            ERC8004ReceiptValidator.settleFailedCheckpoint,
            (idR18004Fail, 78, keccak256("8004-req-fail"), "ipfs://paer-fail-1", "paer-v1")
        );
        _measureAndLog("21 ERC8004ReceiptValidator.settleFailedCheckpoint", address(validator8004), cd, 2);
    }

    function test_Bench_22_VerifyPolicyCapability_Depth8_InternalAndL1() public {
        IPAER.PolicyLeaf[] memory leaves256 = new IPAER.PolicyLeaf[](256);
        for (uint256 i = 0; i < 256; ++i) {
            leaves256[i] = IPAER.PolicyLeaf({
                leafIdx: uint16(i),
                target: address(uint160(0x2000 + i)),
                selector: bytes4(uint32(0x11223300 + i)),
                spendAsset: address(usdc),
                returnAsset: address(0),
                recipient: supplierEOA,
                leafMaxCap: 500,
                leafMinReturnBps: 0,
                leafFlags: 0x0004
            });
        }
        bytes32 root256 = _merkleRoot(leaves256);
        bytes32[] memory proof = _merkleProof(leaves256, 173);
        uint256 mask = uint256(1) << 173;

        uint256 intGas = proofMeter.measureVerifyCapability(paer, root256, mask, leaves256[173], proof);
        console2.log(string.concat("22a verifyPolicyCapability (d=8 internal STATICCALL) | gas=", vm.toString(intGas)));

        bytes memory cd = abi.encodeCall(
            PAER.verifyPolicyCapability, (root256, mask, leaves256[173], proof)
        );
        _measureAndLog("22b verifyPolicyCapability (d=8 standalone L1 tx)", address(paer), cd, 0);
    }

    function test_Bench_23_Baseline_MinimalO1RollingHead() public {
        bytes memory cd = abi.encodeCall(
            BenchmarkMinimalO1RollingHead.stepHead,
            (naiveMandateId, sha256("minimal-o1-step"))
        );
        _measureAndLog("23 Baseline Minimal O(1) Rolling Head (no auth/policy)", address(minO1Reg), cd, 1);
    }

    // =========================================================================
    // Internal Measurement & Cryptographic Helpers
    // =========================================================================

    function _measureAndLog(
        string memory label,
        address target,
        bytes memory cd,
        uint256 actionCount
    ) internal {
        (bool ok, ) = target.call(cd);
        Vm.Gas memory g = vm.lastCallGas();
        require(ok, "benchmark call reverted");

        uint256 zeroBytes;
        uint256 nzBytes;
        for (uint256 i = 0; i < cd.length; ++i) {
            if (cd[i] == 0) ++zeroBytes;
            else ++nzBytes;
        }

        uint256 intrinsic2028 = 21_000 + (4 * zeroBytes + 16 * nzBytes);
        uint256 floor7623     = 21_000 + 10 * (zeroBytes + 4 * nzBytes);
        uint256 l1TxGas       = uint256(g.gasTotalUsed);
        uint256 execPart      = l1TxGas > intrinsic2028 ? l1TxGas - intrinsic2028 : 0;

        if (actionCount > 0) {
            uint256 perActX100 = (l1TxGas * 100) / actionCount;
            console2.log(
                string.concat(
                    label,
                    " | L1_tx_gas=", vm.toString(l1TxGas),
                    " | exec=", vm.toString(execPart),
                    " | calldata_B=", vm.toString(cd.length),
                    " | zero_B=", vm.toString(zeroBytes),
                    " | nz_B=", vm.toString(nzBytes),
                    " | floor7623=", vm.toString(floor7623),
                    " | gas_per_action_x100=", vm.toString(perActX100)
                )
            );
        } else {
            console2.log(
                string.concat(
                    label,
                    " | L1_tx_gas=", vm.toString(l1TxGas),
                    " | exec=", vm.toString(execPart),
                    " | calldata_B=", vm.toString(cd.length),
                    " | floor7623=", vm.toString(floor7623)
                )
            );
        }
    }

    function _guard(uint64 perAct, uint64 cumCap) internal view returns (IPAER.MandateGuard memory) {
        return IPAER.MandateGuard({
            maxPerAction: perAct,
            maxCumSpend: cumCap,
            validAfter: uint40(block.timestamp),
            validUntil: uint40(block.timestamp + 30 days),
            minReturnBps: 0,
            maxBreaches: 3,
            policyFlags: 0
        });
    }

    function _initFourLeafPolicy() internal {
        delete fourLeaves;
        fourLeaves.push(
            IPAER.PolicyLeaf({
                leafIdx: 0,
                target: address(swapPool),
                selector: MockDirectSwapPool.swapExact.selector,
                spendAsset: address(usdc),
                returnAsset: address(weth),
                recipient: address(vault),
                leafMaxCap: 1_000,
                leafMinReturnBps: 0,
                leafFlags: 0x0006
            })
        );
        fourLeaves.push(
            IPAER.PolicyLeaf({
                leafIdx: 1,
                target: address(usdc),
                selector: IERC20Minimal.transfer.selector,
                spendAsset: address(usdc),
                returnAsset: address(0),
                recipient: supplierEOA,
                leafMaxCap: 1_000,
                leafMinReturnBps: 0,
                leafFlags: 0x0004
            })
        );
        fourLeaves.push(
            IPAER.PolicyLeaf({
                leafIdx: 2,
                target: supplierEOA,
                selector: bytes4(0),
                spendAsset: address(0),
                returnAsset: address(0),
                recipient: supplierEOA,
                leafMaxCap: 1_000,
                leafMinReturnBps: 0,
                leafFlags: 0
            })
        );
        fourLeaves.push(
            IPAER.PolicyLeaf({
                leafIdx: 3,
                target: address(usdc),
                selector: IERC20Minimal.approve.selector,
                spendAsset: address(usdc),
                returnAsset: address(0),
                recipient: address(swapPool),
                leafMaxCap: 500,
                leafMinReturnBps: 0,
                leafFlags: 0x0005
            })
        );
        IPAER.PolicyLeaf[] memory mem = new IPAER.PolicyLeaf[](4);
        for (uint256 i = 0; i < 4; ++i) mem[i] = fourLeaves[i];
        fourRoot = _merkleRoot(mem);
    }

    function _leaf4(uint256 idx) internal view returns (IPAER.PolicyLeaf memory) {
        return fourLeaves[idx];
    }

    function _proof4(uint256 idx) internal view returns (bytes32[] memory) {
        IPAER.PolicyLeaf[] memory mem = new IPAER.PolicyLeaf[](4);
        for (uint256 i = 0; i < 4; ++i) mem[i] = fourLeaves[i];
        return _merkleProof(mem, idx);
    }

    function _hashLeaf(IPAER.PolicyLeaf memory l) internal pure returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                uint8(0x00),
                l.leafIdx,
                l.target,
                l.selector,
                l.spendAsset,
                l.returnAsset,
                l.recipient,
                l.leafMaxCap,
                l.leafMinReturnBps,
                l.leafFlags
            )
        );
    }

    function _merkleRoot(IPAER.PolicyLeaf[] memory leaves) internal pure returns (bytes32) {
        uint256 n = leaves.length;
        bytes32[] memory layer = new bytes32[](n);
        for (uint256 i = 0; i < n; ++i) layer[i] = _hashLeaf(leaves[i]);
        while (n > 1) {
            uint256 nextN = n / 2;
            bytes32[] memory next = new bytes32[](nextN);
            for (uint256 i = 0; i < nextN; ++i) {
                next[i] = keccak256(abi.encodePacked(uint8(0x01), layer[2 * i], layer[2 * i + 1]));
            }
            layer = next;
            n = nextN;
        }
        return layer[0];
    }

    function _merkleProof(IPAER.PolicyLeaf[] memory leaves, uint256 idx)
        internal
        pure
        returns (bytes32[] memory proof)
    {
        uint256 n = leaves.length;
        uint256 depth = 0;
        for (uint256 t = n; t > 1; t >>= 1) ++depth;
        proof = new bytes32[](depth);
        bytes32[] memory layer = new bytes32[](n);
        for (uint256 i = 0; i < n; ++i) layer[i] = _hashLeaf(leaves[i]);
        uint256 cur = idx;
        for (uint256 lvl = 0; lvl < depth; ++lvl) {
            proof[lvl] = layer[cur ^ 1];
            uint256 nextN = n / 2;
            bytes32[] memory next = new bytes32[](nextN);
            for (uint256 i = 0; i < nextN; ++i) {
                next[i] = keccak256(abi.encodePacked(uint8(0x01), layer[2 * i], layer[2 * i + 1]));
            }
            layer = next;
            n = nextN;
            cur >>= 1;
        }
    }

    function _regR1(
        uint256 pk,
        uint8 scaleExp,
        uint16 cfgFlags,
        IPAER.MandateGuard memory g,
        bytes32 salt
    ) internal returns (bytes32) {
        return paer.registerMandate(
            0x02, scaleExp, cfgFlags, _pubR1(pk), principalEOA, address(vault), address(0), fourRoot, 0x0f, g, salt
        );
    }

    function _buildBatchR1(bytes32 mId, uint256 pk, bytes32 h0, uint256 m)
        internal
        view
        returns (
            IPAER.ExecutionReceipt[] memory rs,
            bytes[] memory sigs,
            bytes[] memory cp,
            bytes[] memory aux
        )
    {
        rs = new IPAER.ExecutionReceipt[](m);
        sigs = new bytes[](m);
        cp = new bytes[](0);
        aux = new bytes[](m);
        bytes32 prev = h0;
        for (uint256 i = 0; i < m; ++i) {
            rs[i] = _mkRcpt(mId, uint64(i + 1), prev, 10, 0x03, 0x02, sha256(abi.encodePacked("b", i)));
            sigs[i] = _signP256(pk, _rcptDig(rs[i]), false);
            aux[i] = "";
            prev = bytes32(bytes12(rs[i].receiptHead));
        }
    }

    function _mkRcpt(
        bytes32 mId,
        uint64 seq,
        bytes32 prev,
        uint64 qSpend,
        uint8 status,
        uint8 daMode,
        bytes32 daPtr
    ) internal pure returns (IPAER.ExecutionReceipt memory r) {
        bytes32 ih = keccak256(abi.encodePacked("i", mId, seq));
        bytes32 dh = keccak256(abi.encodePacked("d", mId, seq, qSpend));
        bytes32 head = keccak256(abi.encodePacked(bytes32(bytes12(prev)), seq, ih, dh, qSpend, status));
        r = IPAER.ExecutionReceipt({
            mandateId: mId,
            seq: seq,
            receiptHead: head,
            intentHash: ih,
            deltaHash: dh,
            quantizedSpend: qSpend,
            outcomeStatus: status,
            daMode: daMode,
            daCommitment: daPtr
        });
    }

    function _genesisHead(bytes32 mId) internal view returns (bytes32) {
        return bytes32(bytes12(keccak256(abi.encodePacked("PAER_V1", block.chainid, address(paer), mId))));
    }

    function _intentDig(IPAER.ActionIntent memory a) internal view returns (bytes32) {
        bytes32 sh = keccak256(
            abi.encode(
                paer.ACTION_INTENT_TYPEHASH(),
                a.mandateId,
                a.seq,
                a.prevReceiptHead,
                a.intentHash,
                a.target,
                a.callValue,
                a.calldataHash,
                a.maxRawOutflow,
                a.minRawReturn,
                a.daMode,
                a.daCommitment
            )
        );
        return keccak256(abi.encodePacked(hex"1901", paer.domainSeparator(), sh));
    }

    function _rcptDig(IPAER.ExecutionReceipt memory r) internal view returns (bytes32) {
        bytes32 sh = keccak256(
            abi.encode(
                paer.EXECUTION_RECEIPT_TYPEHASH(),
                r.mandateId,
                r.seq,
                r.receiptHead,
                r.intentHash,
                r.deltaHash,
                r.quantizedSpend,
                r.outcomeStatus,
                r.daMode,
                r.daCommitment
            )
        );
        return keccak256(abi.encodePacked(hex"1901", paer.domainSeparator(), sh));
    }

    function _signAtt(uint256 pk, uint64 parentSeq, IPAER.AttenuateParams memory p)
        internal
        view
        returns (bytes memory)
    {
        uint256 pg = (uint256(p.childGuard.maxPerAction) << 192)
            | (uint256(p.childGuard.maxCumSpend) << 128)
            | (uint256(p.childGuard.validAfter) << 88)
            | (uint256(p.childGuard.validUntil) << 48)
            | (uint256(p.childGuard.minReturnBps) << 32)
            | (uint256(p.childGuard.maxBreaches) << 16)
            | uint256(p.childGuard.policyFlags);
        bytes32 sh = keccak256(
            abi.encode(
                paer.ATTENUATE_MANDATE_TYPEHASH(),
                p.parentMandateId,
                parentSeq,
                p.childAlg,
                p.childCfgFlags,
                keccak256(p.childPkEncoded),
                p.childCounterparty,
                p.childLeafMask,
                pg,
                p.salt
            )
        );
        return _signP256(pk, keccak256(abi.encodePacked(hex"1901", paer.domainSeparator(), sh)), false);
    }

    function _pubR1(uint256 pk) internal pure returns (bytes memory) {
        (uint256 qx, uint256 qy) = vm.publicKeyP256(pk);
        return abi.encodePacked(qx, qy);
    }

    function _signP256(uint256 pk, bytes32 digest, bool rehash) internal pure returns (bytes memory) {
        bytes32 m = rehash ? sha256(abi.encodePacked(digest)) : digest;
        (bytes32 r, bytes32 s) = vm.signP256(pk, m);
        uint256 sU = uint256(s);
        if (sU > R1_HALF_N) s = bytes32(R1_N - sU);
        return abi.encodePacked(r, s);
    }

    function _signK1(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        uint256 sU = uint256(s);
        if (sU > K1_HALF_N) {
            s = bytes32(K1_N - sU);
            v = v == 27 ? 28 : 27;
        }
        return abi.encodePacked(r, s, v);
    }

    function _sortGwKeys() internal {
        uint256[3] memory ks = [gw1, gw2, gw3];
        for (uint256 i = 0; i < 3; ++i) {
            for (uint256 j = i + 1; j < 3; ++j) {
                if (vm.addr(ks[i]) > vm.addr(ks[j])) {
                    (ks[i], ks[j]) = (ks[j], ks[i]);
                }
            }
        }
        gw1 = ks[0];
        gw2 = ks[1];
        gw3 = ks[2];
    }
}
