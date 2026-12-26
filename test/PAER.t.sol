// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.31;

import {Test, console2} from "forge-std/Test.sol";
import {IPAER, IPAERSlashHook, IPAERVault} from "../src/interfaces/IPAER.sol";
import {
    IERC20Minimal,
    ICaveatEnforcer,
    IERC8004ValidationRegistry,
    IDESTAView
} from "../src/interfaces/IExternalStandards.sol";
import {PAER} from "../src/PAER.sol";
import {ERC7710ReceiptEnforcer} from "../src/adapters/ERC7710ReceiptEnforcer.sol";
import {ERC8004ReceiptValidator} from "../src/adapters/ERC8004ReceiptValidator.sol";

// =============================================================================
// Clean-Room Mock Infrastructure (ERC-20, Pool, Vault, 7710, 8004, 1271, IDESTA)
// =============================================================================

contract MockERC20 is IERC20Minimal {
    string public name;
    uint8  public decimals;
    mapping(address => uint256) public override balanceOf;
    mapping(address => mapping(address => uint256)) public override allowance;

    constructor(string memory _name, uint8 _decimals) {
        name = _name;
        decimals = _decimals;
    }

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external override returns (bool) {
        require(balanceOf[msg.sender] >= amount, "ERC20: insufficient");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function approve(address spender, uint256 amount) external override returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function increaseAllowance(address spender, uint256 addedValue) external returns (bool) {
        allowance[msg.sender][spender] += addedValue;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 cur = allowance[from][msg.sender];
        if (cur != type(uint256).max) {
            require(cur >= amount, "ERC20: allowance");
            allowance[from][msg.sender] = cur - amount;
        }
        require(balanceOf[from] >= amount, "ERC20: balance");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract PayableBurnERC20 is MockERC20 {
    mapping(address => bool) public authorizedPools;

    constructor(string memory _name, uint8 _decimals) MockERC20(_name, _decimals) {}

    function setPool(address pool, bool ok) external {
        authorizedPools[pool] = ok;
    }

    function poolDebit(address from, address to, uint256 amount) external {
        require(authorizedPools[msg.sender], "not pool");
        require(balanceOf[from] >= amount, "insufficient");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
    }
}

contract MockPAERVault is IPAERVault {
    address public immutable paer;
    address public delegationManager;

    error UnauthorizedVaultCaller(address caller);

    constructor(address _paer, address _delegationManager) {
        paer = _paer;
        delegationManager = _delegationManager;
    }

    receive() external payable {}

    function authorizeEnforcer(address enforcer, bool allowed) external {
        IPAER(paer).setVaultEnforcer(address(this), enforcer, allowed);
    }

    function executeFromPAER(
        bytes32 /*mandateId*/,
        address target,
        uint256 value,
        bytes calldata data
    ) external override returns (bytes memory result) {
        if (msg.sender != paer) revert UnauthorizedVaultCaller(msg.sender);
        bool ok;
        (ok, result) = target.call{value: value}(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(result, 0x20), mload(result))
            }
        }
    }

    function executeFromDelegationManager(
        address target,
        uint256 value,
        bytes calldata data
    ) external returns (bytes memory result) {
        if (msg.sender != delegationManager) revert UnauthorizedVaultCaller(msg.sender);
        bool ok;
        (ok, result) = target.call{value: value}(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(result, 0x20), mload(result))
            }
        }
    }
}

contract MockDirectSwapPool {
    IPAER   public immutable paer;
    bool    public recordContext;
    bool    public observedLocked;
    bytes32 public observedMandateId;
    uint256 public observedSpendPre;

    function setRecordContext(bool on) external {
        recordContext = on;
    }

    bool               public triggerReentrancy;
    IPAER.ActionIntent internal _reIntent;
    IPAER.PolicyLeaf   internal _reLeaf;
    bytes32[]          internal _reProof;
    bytes              internal _reData;
    bytes              internal _reSig;

    constructor(IPAER _paer) {
        paer = _paer;
    }

    function armReentrancy(
        IPAER.ActionIntent calldata intent,
        IPAER.PolicyLeaf calldata leaf,
        bytes32[] calldata proof,
        bytes calldata data,
        bytes calldata sig
    ) external {
        triggerReentrancy = true;
        _reIntent = intent;
        _reLeaf = leaf;
        _reProof = proof;
        _reData = data;
        _reSig = sig;
    }

    function swapExact(
        address recipient,
        PayableBurnERC20 tokenIn,
        MockERC20 tokenOut,
        uint256 amountIn,
        uint256 amountOut
    ) external returns (uint256) {
        if (recordContext) {
            IPAER.ActiveContext memory ctx = paer.getActiveContext();
            observedLocked    = ctx.locked;
            observedMandateId = ctx.mandateId;
            observedSpendPre  = ctx.spendPre;
        }

        if (triggerReentrancy) {
            triggerReentrancy = false;
            paer.executeWithReceipt(_reIntent, _reLeaf, _reProof, _reData, _reSig, "", "");
        }

        tokenIn.poolDebit(msg.sender, address(this), amountIn);
        tokenOut.mint(recipient, amountOut);
        return amountOut;
    }
}

contract MockDelegationManager {
    function redeemSingle(
        ICaveatEnforcer enforcer,
        bytes calldata terms,
        bytes calldata args,
        bytes32 mode,
        bytes calldata executionCalldata,
        bytes32 delegationHash,
        address delegator
    ) external returns (bytes memory out) {
        enforcer.beforeHook(terms, args, mode, executionCalldata, delegationHash, delegator, msg.sender);
        if (mode == bytes32(0) && executionCalldata.length >= 52) {
            address target = address(bytes20(executionCalldata[0:20]));
            uint256 val    = uint256(bytes32(executionCalldata[20:52]));
            out = MockPAERVault(payable(delegator)).executeFromDelegationManager(
                target,
                val,
                executionCalldata[52:]
            );
        }
        enforcer.afterHook(terms, args, mode, executionCalldata, delegationHash, delegator, msg.sender);
    }
}

contract MockERC8004ValidationRegistry is IERC8004ValidationRegistry {
    struct Record {
        address validator;
        uint8   score;
        bytes32 responseHash;
        string  tag;
        uint256 updates;
    }

    mapping(bytes32 => Record)  public records;
    mapping(bytes32 => address) public requestedValidatorOf;
    mapping(bytes32 => uint256) public requestedAgentOf;

    function validationRequest(
        address validatorAddress,
        uint256 agentId,
        string calldata /*requestURI*/,
        bytes32 requestHash
    ) external override {
        requestedValidatorOf[requestHash] = validatorAddress;
        requestedAgentOf[requestHash]     = agentId;
    }

    function getValidationStatus(bytes32 requestHash)
        external
        view
        returns (
            address validatorAddress,
            uint256 agentId,
            uint8 response,
            bytes32 responseHash,
            string memory tag,
            uint256 lastUpdate
        )
    {
        Record storage r = records[requestHash];
        return (
            requestedValidatorOf[requestHash],
            requestedAgentOf[requestHash],
            r.score,
            r.responseHash,
            r.tag,
            r.updates
        );
    }

    function validationResponse(
        bytes32 requestHash,
        uint8 response,
        string calldata /*responseURI*/,
        bytes32 responseHash,
        string calldata tag
    ) external override {
        Record storage r = records[requestHash];
        r.validator    = msg.sender;
        r.score        = response;
        r.responseHash = responseHash;
        r.tag          = tag;
        r.updates     += 1;
    }
}

contract MockERC1271AgentGateway {
    bytes4 internal constant MAGIC = 0x1626ba7e;
    uint256 internal constant K1_HALF_N =
        0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    mapping(address => bool) public isSigner;

    constructor(address s1, address s2, address s3) {
        isSigner[s1] = true;
        isSigner[s2] = true;
        isSigner[s3] = true;
    }

    function isValidSignature(bytes32 digest, bytes calldata sig) external view returns (bytes4) {
        if (sig.length != 130) return 0xffffffff;
        address prev = address(0);
        for (uint256 i = 0; i < 2; ++i) {
            uint256 off = i * 65;
            bytes32 r = bytes32(sig[off : off + 32]);
            bytes32 s = bytes32(sig[off + 32 : off + 64]);
            uint8 v = uint8(sig[off + 64]);
            if (uint256(s) == 0 || uint256(s) > K1_HALF_N || (v != 27 && v != 28)) return 0xffffffff;
            address rec = ecrecover(digest, v, r, s);
            if (rec == address(0) || !isSigner[rec] || rec <= prev) return 0xffffffff;
            prev = rec;
        }
        return MAGIC;
    }
}

contract MockSlashBondVault is IPAERSlashHook {
    address public immutable paer;
    mapping(bytes32 => uint256) public bondOf;
    uint256 public slashEvents;
    bytes32 public lastOffendingId;
    uint8   public lastFraudType;

    error OnlyPAER();

    constructor(address _paer) {
        paer = _paer;
    }

    function postBond(bytes32 rootMandateId) external payable {
        bondOf[rootMandateId] += msg.value;
    }

    function onMandateSlashed(
        bytes32 rootMandateId,
        bytes32 offendingMandateId,
        uint64 /*seq*/,
        uint8 fraudType,
        address challenger
    ) external override {
        if (msg.sender != paer) revert OnlyPAER();
        slashEvents     += 1;
        lastOffendingId  = offendingMandateId;
        lastFraudType    = fraudType;
        uint256 payout   = bondOf[rootMandateId];
        if (payout > 0) {
            bondOf[rootMandateId] = 0;
            (bool ok, ) = challenger.call{value: payout}("");
            require(ok, "bond transfer failed");
        }
    }
}

contract MockDESTARegistry is IDESTAView {
    mapping(bytes32 => PackedState) internal _states;
    mapping(bytes32 => bytes32) public override rootOf;

    function setDeviceState(
        bytes32 deviceId,
        bytes12 head96,
        uint40 epoch,
        uint48 gaps,
        uint40 excursions,
        uint32 cfg
    ) external {
        _states[deviceId] = PackedState(head96, epoch, gaps, excursions, cfg);
        if (rootOf[deviceId] == bytes32(0)) rootOf[deviceId] = deviceId;
    }

    function getDeviceState(bytes32 deviceId) external view override returns (PackedState memory) {
        return _states[deviceId];
    }
}

contract MockColdChainEscrow {
    IDESTAView       public immutable desta;
    PayableBurnERC20 public immutable usdc;
    MockERC20        public immutable milestoneReceiptToken;

    error TelemetrySLABreach(bytes32 deviceId, uint40 epoch, uint40 excursions, uint32 cfg);

    constructor(IDESTAView _desta, PayableBurnERC20 _usdc, MockERC20 _receiptToken) {
        desta = _desta;
        usdc = _usdc;
        milestoneReceiptToken = _receiptToken;
    }

    function settleColdChainDelivery(
        address supplier,
        bytes32 deviceId,
        uint40 minEpoch,
        uint256 usdcAmount
    ) external {
        IDESTAView.PackedState memory s = desta.getDeviceState(deviceId);
        if ((s.cfg & 0x0a) != 0x02 || s.epoch < minEpoch || s.cumulativeExcursions != 0) {
            revert TelemetrySLABreach(deviceId, s.epoch, s.cumulativeExcursions, s.cfg);
        }
        usdc.poolDebit(msg.sender, supplier, usdcAmount);
        milestoneReceiptToken.mint(msg.sender, usdcAmount);
    }
}

// =============================================================================
// PAERTest — Conformance, A1-A4 Adversarial, Composability & 3x1,000 Fuzz Suite
// =============================================================================

contract PAERTest is Test {
    uint256 internal constant R1_P =
        0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff;
    uint256 internal constant R1_N =
        0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    uint256 internal constant R1_HALF_N =
        0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8;
    uint256 internal constant K1_N =
        0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
    uint256 internal constant K1_HALF_N =
        0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    uint256 internal constant PK_R1_ROOT  = 0x50414552; // "PAER"
    uint256 internal constant PK_K1_AGENT = 0xA11CE01;
    uint256 internal constant PK_K1_CP    = 0xFAC11101;
    uint256 internal constant PK_1271_A   = 0x127101;
    uint256 internal constant PK_1271_B   = 0x127102;
    uint256 internal constant PK_1271_C   = 0x127103;

    PAER                          internal paer;
    MockDelegationManager         internal delMgr;
    MockPAERVault                 internal vault;
    PayableBurnERC20              internal usdc;
    MockERC20                     internal weth;
    MockDirectSwapPool            internal swapPool;
    ERC7710ReceiptEnforcer        internal enforcer7710;
    MockERC8004ValidationRegistry internal reg8004;
    ERC8004ReceiptValidator       internal validator8004;
    MockSlashBondVault            internal slashVault;
    MockERC1271AgentGateway       internal gw1271;

    address internal principalEOA;
    address internal supplierEOA;
    address internal challengerEOA;
    address internal cpEOA;

    uint16 internal constant STD_LOCKS = 0xC000; // FLAG_ALLOW_ASYNC_ANCHOR | FLAG_STRICT_INDIRECT_LOCK

    function setUp() public {
        vm.warp(1_760_000_000);

        paer          = new PAER();
        delMgr        = new MockDelegationManager();
        vault         = new MockPAERVault(address(paer), address(delMgr));
        usdc          = new PayableBurnERC20("USD Coin", 6);
        weth          = new MockERC20("Wrapped Ether", 18);
        swapPool      = new MockDirectSwapPool(paer);
        usdc.setPool(address(swapPool), true);

        enforcer7710  = new ERC7710ReceiptEnforcer(paer, address(delMgr));
        vault.authorizeEnforcer(address(enforcer7710), true);

        reg8004       = new MockERC8004ValidationRegistry();
        validator8004 = new ERC8004ReceiptValidator(paer, reg8004, 2, 2_500, 100);
        slashVault    = new MockSlashBondVault(address(paer));

        (address o1, address o2, address o3) = _sortedThreeSigners();
        gw1271 = new MockERC1271AgentGateway(o1, o2, o3);

        principalEOA  = makeAddr("principal");
        supplierEOA   = makeAddr("supplier");
        challengerEOA = makeAddr("challenger");
        cpEOA         = vm.addr(PK_K1_CP);

        usdc.mint(address(vault), 10_000_000e6);
        vm.deal(address(vault), 100 ether);
        vm.deal(address(this), 100 ether);
    }

    // =========================================================================
    // 1. Registration, Curve Validation & Global Key Uniqueness
    // =========================================================================

    function test_RegisterMandate_AllCurves_CurveCheck_And_GlobalKeyUniqueness() public {
        (IPAER.PolicyLeaf[] memory leaves, bytes32 polRoot) = _defaultFourLeafPolicy();
        leaves;
        IPAER.MandateGuard memory g = _defaultGuard(500, 5_000);

        bytes memory pkR1 = _encodeP256PubKey(PK_R1_ROOT);
        bytes32 mR1 = paer.registerMandate(
            0x02, 6, STD_LOCKS, pkR1, principalEOA, address(vault), address(0), polRoot, 0x0f, g, bytes32("S1")
        );
        assertTrue(paer.isAgentKeyRegistered(0x02, pkR1));
        assertEq(paer.rootMandateOf(mR1), mR1);
        assertEq(paer.rotationRootOf(mR1), mR1);

        bytes32 dupHash = keccak256(abi.encodePacked(uint8(0x02), keccak256(pkR1)));
        vm.expectRevert(abi.encodeWithSelector(IPAER.AgentKeyAlreadyRegistered.selector, dupHash));
        paer.registerMandate(
            0x02, 6, STD_LOCKS, pkR1, principalEOA, address(vault), address(0), polRoot, 0x0f, g, bytes32("S2")
        );

        (uint256 qx, uint256 qy) = vm.publicKeyP256(PK_R1_ROOT + 1);
        bytes memory offCurve = abi.encodePacked(qx, (qy + 1) % R1_P);
        vm.expectRevert(abi.encodeWithSelector(IPAER.InvalidSchemeOrKey.selector, uint8(0x02)));
        paer.registerMandate(
            0x02, 6, STD_LOCKS, offCurve, principalEOA, address(vault), address(0), polRoot, 0x0f, g, bytes32("S3")
        );

        bytes memory pkK1 = abi.encodePacked(vm.addr(PK_K1_AGENT));
        bytes32 mK1 = paer.registerMandate(
            0x01, 6, STD_LOCKS, pkK1, principalEOA, address(vault), address(0), polRoot, 0x0f, g, bytes32("S4")
        );
        assertTrue(paer.isAgentKeyRegistered(0x01, pkK1));
        assertTrue(mK1 != bytes32(0));

        address noCodeAddr = makeAddr("noCode");
        vm.expectRevert(abi.encodeWithSelector(IPAER.InvalidSchemeOrKey.selector, uint8(0x03)));
        paer.registerMandate(
            0x03, 6, STD_LOCKS, abi.encodePacked(noCodeAddr), principalEOA, address(vault), address(0), polRoot, 0x0f, g, bytes32("S5")
        );

        bytes32 m1271 = paer.registerMandate(
            0x03, 6, STD_LOCKS, abi.encodePacked(address(gw1271)), principalEOA, address(vault), address(0), polRoot, 0x0f, g, bytes32("S6")
        );
        assertTrue(m1271 != bytes32(0));
    }

    // =========================================================================
    // 2. Synchronous Execution Bracket (`EIP-1153` TSTORE/TLOAD)
    // =========================================================================

    function test_ExecuteWithReceipt_Secp256r1_DEXSwap_PositiveSlippage_And_TransientContext() public {
        (IPAER.PolicyLeaf[] memory leaves, bytes32 polRoot) = _defaultFourLeafPolicy();
        bytes32 mId = _registerR1Mandate(PK_R1_ROOT, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, _defaultGuard(1_000, 10_000), bytes32("SWAP"));
        bytes32 h0 = _genesisHead(mId);

        bytes memory swapData = abi.encodeCall(
            MockDirectSwapPool.swapExact,
            (address(vault), usdc, weth, 250e6, 0.105 ether)
        );
        IPAER.ActionIntent memory intent = IPAER.ActionIntent({
            mandateId: mId,
            seq: 1,
            prevReceiptHead: h0,
            intentHash: keccak256("mcp://swap/usdc-weth/1"),
            target: address(swapPool),
            callValue: 0,
            calldataHash: keccak256(swapData),
            maxRawOutflow: 250e6,
            minRawReturn: 0.098 ether,
            daMode: 0x02,
            daCommitment: sha256("ipfs-swap-transcript-1")
        });

        bytes memory sig = _signP256(PK_R1_ROOT, _intentDigest(intent), false);
        bytes32[] memory proof0 = _policyProof(leaves, 0);

        swapPool.setRecordContext(true);
        paer.executeWithReceipt(intent, leaves[0], proof0, swapData, sig, "", "");

        assertTrue(swapPool.observedLocked());
        assertEq(swapPool.observedMandateId(), mId);
        assertEq(swapPool.observedSpendPre(), 10_000_000e6);

        IPAER.ActiveContext memory postCtx = paer.getActiveContext();
        assertFalse(postCtx.locked);
        assertEq(postCtx.mandateId, bytes32(0));

        IPAER.PackedMandateState memory st = paer.getMandateState(mId);
        assertEq(st.seq, 1);
        assertEq(st.cumSpend, 250);
        assertEq(weth.balanceOf(address(vault)), 0.105 ether);
    }

    function test_ExecuteWithReceipt_Secp256k1_NativeETH_And_CounterpartyCoSig() public {
        (IPAER.PolicyLeaf[] memory leaves, bytes32 polRoot) = _defaultFourLeafPolicy();
        bytes32 mId = paer.registerMandate(
            0x01,
            15,
            0xE000,
            abi.encodePacked(vm.addr(PK_K1_AGENT)),
            principalEOA,
            address(vault),
            cpEOA,
            polRoot,
            0x0f,
            _defaultGuard(500, 2_000),
            bytes32("ETH-COSIG")
        );
        bytes32 h0 = _genesisHead(mId);

        IPAER.ActionIntent memory intent = IPAER.ActionIntent({
            mandateId: mId,
            seq: 1,
            prevReceiptHead: h0,
            intentHash: keccak256("x402://eth-settlement/1"),
            target: supplierEOA,
            callValue: 0.025 ether,
            calldataHash: keccak256(""),
            maxRawOutflow: 0.025 ether,
            minRawReturn: 0,
            daMode: 0x00,
            daCommitment: bytes32(0)
        });

        bytes32 dig = _intentDigest(intent);
        bytes memory agentSig = _signK1(PK_K1_AGENT, dig);
        bytes32[] memory proof2 = _policyProof(leaves, 2);

        vm.expectRevert(abi.encodeWithSelector(IPAER.InvalidCounterpartySignature.selector, mId, cpEOA));
        paer.executeWithReceipt(intent, leaves[2], proof2, "", agentSig, "", "");

        bytes memory cpSig = _signK1(PK_K1_CP, dig);
        uint256 supPre = supplierEOA.balance;
        paer.executeWithReceipt(intent, leaves[2], proof2, "", agentSig, cpSig, "");

        assertEq(supplierEOA.balance - supPre, 0.025 ether);
        assertEq(paer.getMandateState(mId).cumSpend, 25);
    }

    function test_ExecuteWithReceipt_BoundedApprove_DebitsResidualAllowance() public {
        (IPAER.PolicyLeaf[] memory leaves, bytes32 polRoot) = _defaultFourLeafPolicy();
        bytes32 mId = _registerR1Mandate(PK_R1_ROOT, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, _defaultGuard(500, 2_000), bytes32("APPROVE"));
        bytes32 h0 = _genesisHead(mId);

        bytes memory appData = abi.encodeCall(IERC20Minimal.approve, (address(swapPool), 300e6));
        IPAER.ActionIntent memory intent = IPAER.ActionIntent({
            mandateId: mId,
            seq: 1,
            prevReceiptHead: h0,
            intentHash: keccak256("approve-300-usdc"),
            target: address(usdc),
            callValue: 0,
            calldataHash: keccak256(appData),
            maxRawOutflow: 300e6,
            minRawReturn: 0,
            daMode: 0x00,
            daCommitment: bytes32(0)
        });

        paer.executeWithReceipt(
            intent,
            leaves[3],
            _policyProof(leaves, 3),
            appData,
            _signP256(PK_R1_ROOT, _intentDigest(intent), false),
            "",
            ""
        );

        assertEq(usdc.allowance(address(vault), address(swapPool)), 300e6);
        assertEq(paer.getMandateState(mId).cumSpend, 300);
    }

    // =========================================================================
    // 3. Asynchronous Anchoring, SHA-256 Wrapper, ERC-1271, Batch & DA Modes
    // =========================================================================

    function test_AnchorReceipt_Secp256r1_Sha256Wrapper_ERC1271_And_SoftBreachAutoPause() public {
        (, bytes32 polRoot) = _defaultFourLeafPolicy();
        IPAER.MandateGuard memory g = _defaultGuard(200, 1_000);
        g.maxBreaches = 1;

        bytes32 mSha = _registerR1Mandate(PK_R1_ROOT, 6, 0xC001, principalEOA, polRoot, 0x0f, g, bytes32("SHA-WRAP"));
        bytes32 h0 = _genesisHead(mSha);

        IPAER.ExecutionReceipt memory r1 = _buildReceipt(
            mSha, 1, h0, keccak256("x402-1"), keccak256("delta-1"), 40, 0x02, 0x02, sha256("cid-1")
        );
        bytes memory badRawSig = _signP256(PK_R1_ROOT, _receiptDigest(r1), false);
        vm.expectRevert(abi.encodeWithSelector(IPAER.InvalidSignature.selector, mSha, uint8(0x02)));
        paer.anchorReceipt(r1, h0, badRawSig, "", "");

        paer.anchorReceipt(r1, h0, _signP256(PK_R1_ROOT, _receiptDigest(r1), true), "", "");
        assertEq(paer.getMandateState(mSha).breachCount, 1);
        assertEq(paer.getMandateState(mSha).cfg & paer.FLAG_PAUSED(), 0);

        bytes32 p1Sha = bytes32(bytes12(r1.receiptHead));
        IPAER.ExecutionReceipt memory r2 = _buildReceipt(
            mSha, 2, p1Sha, keccak256("x402-2"), keccak256("delta-2"), 0, 0x02, 0x00, bytes32(0)
        );
        paer.anchorReceipt(r2, p1Sha, _signP256(PK_R1_ROOT, _receiptDigest(r2), true), "", "");
        IPAER.PackedMandateState memory stPaused = paer.getMandateState(mSha);
        assertEq(stPaused.seq, 2);
        assertEq(stPaused.breachCount, 2);
        assertTrue((stPaused.cfg & paer.FLAG_PAUSED()) != 0);

        bytes32 p2Sha = bytes32(bytes12(r2.receiptHead));
        IPAER.ExecutionReceipt memory r3 = _buildReceipt(
            mSha, 3, p2Sha, keccak256("x402-3"), keccak256("delta-3"), 10, 0x03, 0x00, bytes32(0)
        );
        bytes memory sig3 = _signP256(PK_R1_ROOT, _receiptDigest(r3), true);
        vm.expectRevert(abi.encodeWithSelector(IPAER.MandateNotLive.selector, mSha, stPaused.cfg));
        paer.anchorReceipt(r3, p2Sha, sig3, "", "");

        bytes32 m1271 = paer.registerMandate(
            0x03, 6, STD_LOCKS, abi.encodePacked(address(gw1271)), principalEOA, address(vault), address(0), polRoot, 0x0f, _defaultGuard(200, 1_000), bytes32("GW1271")
        );
        bytes32 h0Gw = _genesisHead(m1271);
        IPAER.ExecutionReceipt memory rGw = _buildReceipt(
            m1271, 1, h0Gw, keccak256("gw-1"), keccak256("gw-delta"), 75, 0x03, 0x00, bytes32(0)
        );
        paer.anchorReceipt(rGw, h0Gw, _sign1271TwoOfThree(_receiptDigest(rGw)), "", "");
        assertEq(paer.getMandateState(m1271).cumSpend, 75);
    }

    function test_AnchorReceiptBatch_16Actions_AmortizedContinuity() public {
        (, bytes32 polRoot) = _defaultFourLeafPolicy();
        bytes32 mId = _registerR1Mandate(PK_R1_ROOT, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, _defaultGuard(100, 10_000), bytes32("BATCH16"));
        bytes32 h0 = _genesisHead(mId);

        IPAER.ExecutionReceipt[] memory rcpts = new IPAER.ExecutionReceipt[](16);
        bytes[] memory sigs = new bytes[](16);
        bytes[] memory cpSigs = new bytes[](0);
        bytes[] memory auxs = new bytes[](16);

        bytes32 prev = h0;
        for (uint256 i = 0; i < 16; ++i) {
            rcpts[i] = _buildReceipt(
                mId,
                uint64(i + 1),
                prev,
                keccak256(abi.encodePacked("intent-", i)),
                keccak256(abi.encodePacked("delta-", i)),
                25,
                0x03,
                0x02,
                sha256(abi.encodePacked("cid-", i))
            );
            sigs[i] = _signP256(PK_R1_ROOT, _receiptDigest(rcpts[i]), false);
            auxs[i] = "";
            prev = bytes32(bytes12(rcpts[i].receiptHead));
        }

        paer.anchorReceiptBatch(rcpts, h0, sigs, cpSigs, auxs);
        IPAER.PackedMandateState memory st = paer.getMandateState(mId);
        assertEq(st.seq, 16);
        assertEq(st.cumSpend, 400);
        assertEq(st.head96, bytes12(prev));
    }

    function test_AllFourDAModes_None_Calldata_CIDv1_And_EIP4844PreAndLateBlobs() public {
        (, bytes32 polRoot) = _defaultFourLeafPolicy();
        bytes32 mId = _registerR1Mandate(PK_R1_ROOT, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, _defaultGuard(100, 5_000), bytes32("DAMODES"));
        bytes32 prev = _genesisHead(mId);

        IPAER.ExecutionReceipt memory r0 = _buildReceipt(mId, 1, prev, keccak256("i0"), keccak256("d0"), 10, 0x03, 0x00, bytes32(0));
        paer.anchorReceipt(r0, prev, _signP256(PK_R1_ROOT, _receiptDigest(r0), false), "", "");
        prev = bytes32(bytes12(r0.receiptHead));

        bytes memory transcript = bytes('{"tool":"x402.fetch","cost_usdc":15}');
        IPAER.ExecutionReceipt memory r1 = _buildReceipt(mId, 2, prev, keccak256("i1"), keccak256("d1"), 15, 0x03, 0x01, keccak256(transcript));
        bytes memory sig1 = _signP256(PK_R1_ROOT, _receiptDigest(r1), false);
        vm.expectRevert(
            abi.encodeWithSelector(IPAER.InvalidDACommitment.selector, uint8(0x01), keccak256(transcript), keccak256("tampered"))
        );
        paer.anchorReceipt(r1, prev, sig1, "", "tampered");
        paer.anchorReceipt(r1, prev, sig1, "", transcript);
        prev = bytes32(bytes12(r1.receiptHead));

        IPAER.ExecutionReceipt memory r2 = _buildReceipt(mId, 3, prev, keccak256("i2"), keccak256("d2"), 20, 0x03, 0x02, sha256("parquet-trace"));
        paer.anchorReceipt(r2, prev, _signP256(PK_R1_ROOT, _receiptDigest(r2), false), "", "");
        prev = bytes32(bytes12(r2.receiptHead));

        bytes32 vBlob = bytes32(uint256(0x01) << 248 | uint256(uint248(uint256(sha256("kzg-commitment")))));
        bytes32[] memory blobs = new bytes32[](1);
        blobs[0] = vBlob;
        vm.blobhashes(blobs);

        IPAER.ExecutionReceipt memory r3Late = _buildReceipt(mId, 4, prev, keccak256("i3"), keccak256("d3"), 25, 0x03, 0x03, bytes32(0));
        paer.anchorReceipt(r3Late, prev, _signP256(PK_R1_ROOT, _receiptDigest(r3Late), false), "", abi.encodePacked(uint8(0), uint32(2048)));
        prev = bytes32(bytes12(r3Late.receiptHead));

        IPAER.ExecutionReceipt memory r4Pre = _buildReceipt(mId, 5, prev, keccak256("i4"), keccak256("d4"), 30, 0x03, 0x03, vBlob);
        paer.anchorReceipt(r4Pre, prev, _signP256(PK_R1_ROOT, _receiptDigest(r4Pre), false), "", hex"00");
        assertEq(paer.getMandateState(mId).seq, 5);
    }

    // =========================================================================
    // 4. Adversarial Suite A1–A4 (Theorems 1–4)
    // =========================================================================

    function test_A1_AuthorityClosure_BlocksIndirectApprovals_Permits_SelfCalls_And_CrossAssetETH() public {
        IPAER.PolicyLeaf[] memory badLeaves = new IPAER.PolicyLeaf[](4);
        badLeaves[0] = IPAER.PolicyLeaf({
            leafIdx: 0,
            target: address(usdc),
            selector: bytes4(0x095ea7b3),
            spendAsset: address(usdc),
            returnAsset: address(0),
            recipient: supplierEOA,
            leafMaxCap: 500,
            leafMinReturnBps: 0,
            leafFlags: 0
        });
        badLeaves[1] = IPAER.PolicyLeaf({
            leafIdx: 1,
            target: address(usdc),
            selector: bytes4(0x39509351),
            spendAsset: address(usdc),
            returnAsset: address(0),
            recipient: supplierEOA,
            leafMaxCap: 500,
            leafMinReturnBps: 0,
            leafFlags: 0x0001
        });
        badLeaves[2] = IPAER.PolicyLeaf({
            leafIdx: 2,
            target: address(paer),
            selector: IPAER.setMandatePause.selector,
            spendAsset: address(0),
            returnAsset: address(0),
            recipient: address(0),
            leafMaxCap: 500,
            leafMinReturnBps: 0,
            leafFlags: 0
        });
        badLeaves[3] = IPAER.PolicyLeaf({
            leafIdx: 3,
            target: address(usdc),
            selector: IERC20Minimal.transfer.selector,
            spendAsset: address(usdc),
            returnAsset: address(0),
            recipient: supplierEOA,
            leafMaxCap: 500,
            leafMinReturnBps: 0,
            leafFlags: 0x0004
        });

        bytes32 badRoot = _policyMerkleRoot(badLeaves);
        bytes32 mId = _registerR1Mandate(PK_R1_ROOT, 6, STD_LOCKS, principalEOA, badRoot, 0x0f, _defaultGuard(500, 5_000), bytes32("A1-LOCK"));
        bytes32 h0 = _genesisHead(mId);

        bytes memory appCall = abi.encodeCall(IERC20Minimal.approve, (supplierEOA, 100e6));
        IPAER.ActionIntent memory iApp = _mkIntent(mId, 1, h0, address(usdc), 0, appCall, 100e6, 0);
        bytes memory sigApp = _signP256(PK_R1_ROOT, _intentDigest(iApp), false);
        bytes32[] memory p0 = _policyProof(badLeaves, 0);
        vm.expectRevert(abi.encodeWithSelector(IPAER.IndirectAuthorityBlocked.selector, bytes4(0x095ea7b3)));
        paer.executeWithReceipt(iApp, badLeaves[0], p0, appCall, sigApp, "", "");

        bytes memory incCall = abi.encodeCall(MockERC20.increaseAllowance, (supplierEOA, 100e6));
        IPAER.ActionIntent memory iInc = _mkIntent(mId, 1, h0, address(usdc), 0, incCall, 100e6, 0);
        bytes memory sigInc = _signP256(PK_R1_ROOT, _intentDigest(iInc), false);
        bytes32[] memory p1 = _policyProof(badLeaves, 1);
        vm.expectRevert(abi.encodeWithSelector(IPAER.IndirectAuthorityBlocked.selector, bytes4(0x39509351)));
        paer.executeWithReceipt(iInc, badLeaves[1], p1, incCall, sigInc, "", "");

        bytes memory pauseCall = abi.encodeCall(IPAER.setMandatePause, (mId, true));
        IPAER.ActionIntent memory iSelf = _mkIntent(mId, 1, h0, address(paer), 0, pauseCall, 0, 0);
        bytes memory sigSelf = _signP256(PK_R1_ROOT, _intentDigest(iSelf), false);
        bytes32[] memory p2 = _policyProof(badLeaves, 2);
        vm.expectRevert(abi.encodeWithSelector(IPAER.TargetMismatchOrSelfCall.selector, address(paer)));
        paer.executeWithReceipt(iSelf, badLeaves[2], p2, pauseCall, sigSelf, "", "");

        bytes memory xferCall = abi.encodeCall(IERC20Minimal.transfer, (supplierEOA, 50e6));
        IPAER.ActionIntent memory iSmuggle = _mkIntent(mId, 1, h0, address(usdc), 1 ether, xferCall, 50e6, 0);
        bytes memory sigSmuggle = _signP256(PK_R1_ROOT, _intentDigest(iSmuggle), false);
        bytes32[] memory p3 = _policyProof(badLeaves, 3);
        vm.expectRevert(abi.encodeWithSelector(IPAER.NativeValueNotAuthorized.selector, 1 ether));
        paer.executeWithReceipt(iSmuggle, badLeaves[3], p3, xferCall, sigSmuggle, "", "");
    }

    function test_A1_AuthorityClosure_RecipientPinning_DirtyAddrBits_Reentrancy_And_SlippageFloors() public {
        (IPAER.PolicyLeaf[] memory leaves, bytes32 polRoot) = _defaultFourLeafPolicy();
        bytes32 mId = _registerR1Mandate(PK_R1_ROOT, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, _defaultGuard(500, 5_000), bytes32("A1-PIN"));
        bytes32 h0 = _genesisHead(mId);
        bytes32[] memory p1 = _policyProof(leaves, 1);

        address attacker = makeAddr("attacker");
        bytes memory wrongRecipData = abi.encodeCall(IERC20Minimal.transfer, (attacker, 50e6));
        IPAER.ActionIntent memory iWrong = _mkIntent(mId, 1, h0, address(usdc), 0, wrongRecipData, 50e6, 0);
        bytes memory sigWrong = _signP256(PK_R1_ROOT, _intentDigest(iWrong), false);
        vm.expectRevert(abi.encodeWithSelector(IPAER.RecipientMismatch.selector, supplierEOA, attacker));
        paer.executeWithReceipt(iWrong, leaves[1], p1, wrongRecipData, sigWrong, "", "");

        uint256 dirtyWord = (uint256(1) << 200) | uint256(uint160(supplierEOA));
        bytes memory dirtyData = abi.encodePacked(IERC20Minimal.transfer.selector, dirtyWord, uint256(50e6));
        IPAER.ActionIntent memory iDirty = _mkIntent(mId, 1, h0, address(usdc), 0, dirtyData, 50e6, 0);
        bytes memory sigDirty = _signP256(PK_R1_ROOT, _intentDigest(iDirty), false);
        vm.expectRevert(IPAER.InvalidCalldataSelector.selector);
        paer.executeWithReceipt(iDirty, leaves[1], p1, dirtyData, sigDirty, "", "");

        bytes32[] memory p0 = _policyProof(leaves, 0);
        bytes memory lowSwapData = abi.encodeCall(
            MockDirectSwapPool.swapExact,
            (address(vault), usdc, weth, 200e6, 0.08 ether)
        );
        IPAER.ActionIntent memory iSlip = _mkIntent(mId, 1, h0, address(swapPool), 0, lowSwapData, 200e6, 0.10 ether);
        bytes memory sigSlip = _signP256(PK_R1_ROOT, _intentDigest(iSlip), false);
        vm.expectRevert(abi.encodeWithSelector(IPAER.ReturnBelowMinimum.selector, 0.08 ether, 0.10 ether));
        paer.executeWithReceipt(iSlip, leaves[0], p0, lowSwapData, sigSlip, "", "");

        bytes memory okSwapData = abi.encodeCall(
            MockDirectSwapPool.swapExact,
            (address(vault), usdc, weth, 100e6, 0.05 ether)
        );
        IPAER.ActionIntent memory iOk = _mkIntent(mId, 1, h0, address(swapPool), 0, okSwapData, 100e6, 0.04 ether);
        bytes memory sigOk = _signP256(PK_R1_ROOT, _intentDigest(iOk), false);
        swapPool.armReentrancy(iOk, leaves[0], p0, okSwapData, sigOk);

        vm.expectRevert(IPAER.ReentrancyLocked.selector);
        paer.executeWithReceipt(iOk, leaves[0], p0, okSwapData, sigOk, "", "");
    }

    function test_A2_SubAgentAttenuation_MonotoneConstraints_And_DepthBounds() public {
        (IPAER.PolicyLeaf[] memory leaves, bytes32 polRoot) = _defaultFourLeafPolicy();
        leaves;
        IPAER.MandateGuard memory rootG = IPAER.MandateGuard({
            maxPerAction: 400,
            maxCumSpend: 1_000,
            validAfter: uint40(block.timestamp),
            validUntil: uint40(block.timestamp + 7 days),
            minReturnBps: 9_800,
            maxBreaches: 2,
            policyFlags: 0x0003
        });

        bytes32 rootId = _registerR1Mandate(PK_R1_ROOT, 6, STD_LOCKS, principalEOA, polRoot, 0x07, rootG, bytes32("ATT-ROOT"));

        IPAER.MandateGuard memory validChildG = IPAER.MandateGuard({
            maxPerAction: 200,
            maxCumSpend: 500,
            validAfter: uint40(block.timestamp + 1 hours),
            validUntil: uint40(block.timestamp + 3 days),
            minReturnBps: 9_900,
            maxBreaches: 1,
            policyFlags: 0x0003
        });

        IPAER.AttenuateParams memory badMaskP = IPAER.AttenuateParams({
            parentMandateId: rootId,
            childAlg: 0x02,
            childCfgFlags: STD_LOCKS,
            childPkEncoded: _encodeP256PubKey(PK_R1_ROOT + 10),
            childCounterparty: address(0),
            childLeafMask: 0x0f,
            childGuard: validChildG,
            salt: bytes32("BAD-MASK")
        });
        bytes memory sigBadMask = _signAttenuation(PK_R1_ROOT, 0, badMaskP);
        vm.expectRevert(IPAER.AttenuationViolation.selector);
        paer.attenuateMandate(badMaskP, sigBadMask);

        IPAER.AttenuateParams memory stripLockP = badMaskP;
        stripLockP.childLeafMask = 0x03;
        stripLockP.childCfgFlags = 0x4000;
        bytes memory sigStrip = _signAttenuation(PK_R1_ROOT, 0, stripLockP);
        vm.expectRevert(IPAER.AttenuationViolation.selector);
        paer.attenuateMandate(stripLockP, sigStrip);

        IPAER.AttenuateParams memory lateExpP = badMaskP;
        lateExpP.childLeafMask = 0x03;
        lateExpP.childGuard.validUntil = uint40(block.timestamp + 10 days);
        bytes memory sigLate = _signAttenuation(PK_R1_ROOT, 0, lateExpP);
        vm.expectRevert(IPAER.AttenuationViolation.selector);
        paer.attenuateMandate(lateExpP, sigLate);

        IPAER.AttenuateParams memory okChildP = badMaskP;
        okChildP.childLeafMask = 0x03;
        okChildP.childCfgFlags = STD_LOCKS;
        okChildP.childGuard.validUntil = uint40(block.timestamp + 3 days);
        bytes32 childId = paer.attenuateMandate(okChildP, _signAttenuation(PK_R1_ROOT, 0, okChildP));
        assertEq(paer.rootMandateOf(childId), rootId);
        assertEq(paer.parentOf(childId), rootId);

        IPAER.AttenuateParams memory grandP = okChildP;
        grandP.parentMandateId = childId;
        grandP.childPkEncoded = _encodeP256PubKey(PK_R1_ROOT + 11);
        grandP.childLeafMask = 0x02;
        grandP.childGuard.maxCumSpend = 250;
        grandP.salt = bytes32("GRANDCHILD");
        bytes32 grandId = paer.attenuateMandate(grandP, _signAttenuation(PK_R1_ROOT + 10, 0, grandP));
        assertEq(paer.rootMandateOf(grandId), rootId);
        assertEq(paer.parentOf(grandId), childId);
        assertEq((paer.getMandateState(grandId).cfg >> 5) & 0x07, 2);
    }

    function test_A2_SiblingSubAgents_SharedRootBudget_PreventsSybilBudgetMultiplication() public {
        (IPAER.PolicyLeaf[] memory leaves, bytes32 polRoot) = _defaultFourLeafPolicy();
        bytes32 rootId = _registerR1Mandate(PK_R1_ROOT, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, _defaultGuard(600, 1_000), bytes32("SYBIL-ROOT"));

        IPAER.AttenuateParams memory pA = IPAER.AttenuateParams({
            parentMandateId: rootId,
            childAlg: 0x02,
            childCfgFlags: STD_LOCKS,
            childPkEncoded: _encodeP256PubKey(PK_R1_ROOT + 21),
            childCounterparty: address(0),
            childLeafMask: 0x02,
            childGuard: _defaultGuard(600, 600),
            salt: bytes32("CHILD-A")
        });
        bytes32 childA = paer.attenuateMandate(pA, _signAttenuation(PK_R1_ROOT, 0, pA));

        IPAER.AttenuateParams memory pB = pA;
        pB.childPkEncoded = _encodeP256PubKey(PK_R1_ROOT + 22);
        pB.salt = bytes32("CHILD-B");
        bytes32 childB = paer.attenuateMandate(pB, _signAttenuation(PK_R1_ROOT, 0, pB));

        bytes memory xfer600 = abi.encodeCall(IERC20Minimal.transfer, (supplierEOA, 600e6));
        IPAER.ActionIntent memory iA = _mkIntent(childA, 1, _genesisHead(childA), address(usdc), 0, xfer600, 600e6, 0);
        paer.executeWithReceipt(
            iA, leaves[1], _policyProof(leaves, 1), xfer600, _signP256(PK_R1_ROOT + 21, _intentDigest(iA), false), "", ""
        );
        assertEq(paer.getMandateState(childA).cumSpend, 600);
        assertEq(paer.getMandateState(rootId).cumSpend, 600);

        bytes memory xfer500 = abi.encodeCall(IERC20Minimal.transfer, (supplierEOA, 500e6));
        IPAER.ActionIntent memory iBFail = _mkIntent(childB, 1, _genesisHead(childB), address(usdc), 0, xfer500, 500e6, 0);
        bytes memory sigBFail = _signP256(PK_R1_ROOT + 22, _intentDigest(iBFail), false);
        bytes32[] memory proof1 = _policyProof(leaves, 1);
        vm.expectRevert(abi.encodeWithSelector(IPAER.SpendCapExceeded.selector, rootId, uint256(1_100), uint256(1_000)));
        paer.executeWithReceipt(iBFail, leaves[1], proof1, xfer500, sigBFail, "", "");

        bytes memory xfer400 = abi.encodeCall(IERC20Minimal.transfer, (supplierEOA, 400e6));
        IPAER.ActionIntent memory iBOk = _mkIntent(childB, 1, _genesisHead(childB), address(usdc), 0, xfer400, 400e6, 0);
        paer.executeWithReceipt(
            iBOk, leaves[1], proof1, xfer400, _signP256(PK_R1_ROOT + 22, _intentDigest(iBOk), false), "", ""
        );
        assertEq(paer.getMandateState(rootId).cumSpend, 1_000);
    }

    function test_A2_SignatureMalleabilityHighS_And_CrossChainForkReplayRejected() public {
        (, bytes32 polRoot) = _defaultFourLeafPolicy();
        bytes32 mId = _registerR1Mandate(PK_R1_ROOT, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, _defaultGuard(100, 1_000), bytes32("MALLEABLE"));
        bytes32 h0 = _genesisHead(mId);

        IPAER.ExecutionReceipt memory r1 = _buildReceipt(mId, 1, h0, keccak256("i1"), keccak256("d1"), 10, 0x03, 0x00, bytes32(0));
        bytes32 dig = _receiptDigest(r1);
        bytes memory lowSig = _signP256(PK_R1_ROOT, dig, false);

        bytes32 rVal;
        uint256 sVal;
        assembly ("memory-safe") {
            rVal := mload(add(lowSig, 0x20))
            sVal := mload(add(lowSig, 0x40))
        }
        bytes memory highSig = abi.encodePacked(rVal, bytes32(R1_N - sVal));
        vm.expectRevert(abi.encodeWithSelector(IPAER.InvalidSignature.selector, mId, uint8(0x02)));
        paer.anchorReceipt(r1, h0, highSig, "", "");

        uint256 origChain = block.chainid;
        vm.chainId(84532);
        vm.expectRevert(abi.encodeWithSelector(IPAER.InvalidSignature.selector, mId, uint8(0x02)));
        paer.anchorReceipt(r1, h0, lowSig, "", "");
        vm.chainId(origChain);

        bytes32 freshLowSig = _receiptDigest(r1);
        paer.anchorReceipt(r1, h0, _signP256(PK_R1_ROOT, freshLowSig, false), "", "");
        assertEq(paer.getMandateState(mId).seq, 1);
    }

    function test_A3_OmissionResistance_SequenceSkip_Replay_TamperedChainLink_And_DisabledAsync() public {
        (, bytes32 polRoot) = _defaultFourLeafPolicy();
        bytes32 mSyncOnly = _registerR1Mandate(PK_R1_ROOT + 30, 6, 0x8000, principalEOA, polRoot, 0x0f, _defaultGuard(100, 1_000), bytes32("SYNCONLY"));
        bytes32 h0Sync = _genesisHead(mSyncOnly);
        IPAER.ExecutionReceipt memory rSync = _buildReceipt(mSyncOnly, 1, h0Sync, keccak256("i"), keccak256("d"), 10, 0x03, 0x00, bytes32(0));
        bytes memory sigSync = _signP256(PK_R1_ROOT + 30, _receiptDigest(rSync), false);
        vm.expectRevert(abi.encodeWithSelector(IPAER.AsyncAnchorDisabled.selector, mSyncOnly));
        paer.anchorReceipt(rSync, h0Sync, sigSync, "", "");

        bytes32 mId = _registerR1Mandate(PK_R1_ROOT, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, _defaultGuard(100, 1_000), bytes32("A3-OMIT"));
        bytes32 h0 = _genesisHead(mId);
        IPAER.ExecutionReceipt memory skipR = _buildReceipt(mId, 2, h0, keccak256("skip"), keccak256("d"), 10, 0x03, 0x00, bytes32(0));
        bytes memory sigSkip = _signP256(PK_R1_ROOT, _receiptDigest(skipR), false);
        vm.expectRevert(abi.encodeWithSelector(IPAER.InvalidSequence.selector, uint64(1), uint64(2)));
        paer.anchorReceipt(skipR, h0, sigSkip, "", "");

        IPAER.ExecutionReceipt memory r1 = _buildReceipt(mId, 1, h0, keccak256("ok1"), keccak256("d1"), 10, 0x03, 0x00, bytes32(0));
        bytes memory sig1 = _signP256(PK_R1_ROOT, _receiptDigest(r1), false);
        paer.anchorReceipt(r1, h0, sig1, "", "");

        vm.expectRevert(
            abi.encodeWithSelector(IPAER.InvalidChainLink.selector, bytes12(r1.receiptHead), bytes12(h0))
        );
        paer.anchorReceipt(r1, h0, sig1, "", "");

        bytes32 fakePrev = keccak256("forged-predecessor");
        IPAER.ExecutionReceipt memory r2BadLink = _buildReceipt(mId, 2, fakePrev, keccak256("ok2"), keccak256("d2"), 10, 0x03, 0x00, bytes32(0));
        bytes memory sig2Bad = _signP256(PK_R1_ROOT, _receiptDigest(r2BadLink), false);
        vm.expectRevert(
            abi.encodeWithSelector(IPAER.InvalidChainLink.selector, bytes12(r1.receiptHead), bytes12(fakePrev))
        );
        paer.anchorReceipt(r2BadLink, fakePrev, sig2Bad, "", "");
    }

    function test_A4_Equivocation_BenignResignSafe_SiblingSeq1Safe_And_5ETHBondSlashHook() public {
        (, bytes32 polRoot) = _defaultFourLeafPolicy();
        bytes32 rootId = _registerR1Mandate(PK_R1_ROOT, 6, STD_LOCKS, address(slashVault), polRoot, 0x0f, _defaultGuard(200, 2_000), bytes32("SLASH-5ETH"));
        slashVault.postBond{value: 5 ether}(rootId);

        IPAER.AttenuateParams memory pA = IPAER.AttenuateParams({
            parentMandateId: rootId,
            childAlg: 0x02,
            childCfgFlags: STD_LOCKS,
            childPkEncoded: _encodeP256PubKey(PK_R1_ROOT + 41),
            childCounterparty: address(0),
            childLeafMask: 0x02,
            childGuard: _defaultGuard(100, 500),
            salt: bytes32("SIB-A")
        });
        bytes32 childA = paer.attenuateMandate(pA, _signAttenuation(PK_R1_ROOT, 0, pA));

        IPAER.AttenuateParams memory pB = pA;
        pB.childPkEncoded = _encodeP256PubKey(PK_R1_ROOT + 42);
        pB.salt = bytes32("SIB-B");
        bytes32 childB = paer.attenuateMandate(pB, _signAttenuation(PK_R1_ROOT, 0, pB));

        IPAER.ExecutionReceipt memory rA1 = _buildReceipt(childA, 1, _genesisHead(childA), keccak256("a1"), keccak256("da1"), 30, 0x03, 0x00, bytes32(0));
        bytes memory sigA1 = _signP256(PK_R1_ROOT + 41, _receiptDigest(rA1), false);
        vm.expectRevert(IPAER.FraudProofInvalid.selector);
        paer.challengeReceiptEquivocation(rA1, sigA1, rA1, sigA1);

        IPAER.ExecutionReceipt memory rB1 = _buildReceipt(childB, 1, _genesisHead(childB), keccak256("b1"), keccak256("db1"), 40, 0x03, 0x00, bytes32(0));
        bytes memory sigB1 = _signP256(PK_R1_ROOT + 42, _receiptDigest(rB1), false);
        vm.expectRevert(IPAER.FraudProofInvalid.selector);
        paer.challengeReceiptEquivocation(rA1, sigA1, rB1, sigB1);

        IPAER.ExecutionReceipt memory rAFork = _buildReceipt(childA, 1, _genesisHead(childA), keccak256("a1-x402-fork"), keccak256("da1-fork"), 90, 0x03, 0x00, bytes32(0));
        bytes memory sigAFork = _signP256(PK_R1_ROOT + 41, _receiptDigest(rAFork), false);

        uint256 chalPre = challengerEOA.balance;
        vm.prank(challengerEOA);
        paer.challengeReceiptEquivocation(rA1, sigA1, rAFork, sigAFork);

        assertEq(challengerEOA.balance - chalPre, 5 ether);
        assertEq(slashVault.slashEvents(), 1);
        assertTrue((paer.getMandateState(rootId).cfg & paer.FLAG_SLASHED()) != 0);
        assertTrue((paer.getMandateState(childA).cfg & paer.FLAG_SLASHED()) != 0);
        assertTrue((paer.getMandateState(childB).cfg & paer.FLAG_SLASHED()) != 0);
        assertEq(paer.getMandateState(rootId).cfg & paer.FLAG_ACTIVE(), 0);
    }

    function test_A4_CrossRotationEquivocation_And_PolicyViolationReceiptChallenge() public {
        (, bytes32 polRoot) = _defaultFourLeafPolicy();
        bytes32 mOld = _registerR1Mandate(PK_R1_ROOT, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, _defaultGuard(100, 1_000), bytes32("ROT-EQUIV"));
        bytes32 h0 = _genesisHead(mOld);

        IPAER.ExecutionReceipt memory r1 = _buildReceipt(mOld, 1, h0, keccak256("i1"), keccak256("d1"), 50, 0x03, 0x00, bytes32(0));
        paer.anchorReceipt(r1, h0, _signP256(PK_R1_ROOT, _receiptDigest(r1), false), "", "");

        bytes32 mNew = _rotateR1ToR1(mOld, 1, PK_R1_ROOT, PK_R1_ROOT + 60, bytes32("ROT-NEW"));

        IPAER.ExecutionReceipt memory r2Old = _buildReceipt(mOld, 2, r1.receiptHead, keccak256("old-2"), keccak256("d2"), 20, 0x03, 0x00, bytes32(0));
        IPAER.ExecutionReceipt memory r2New = _buildReceipt(mNew, 2, r1.receiptHead, keccak256("new-2"), keccak256("d2"), 20, 0x03, 0x00, bytes32(0));
        paer.challengeReceiptEquivocation(
            r2Old,
            _signP256(PK_R1_ROOT, _receiptDigest(r2Old), false),
            r2New,
            _signP256(PK_R1_ROOT + 60, _receiptDigest(r2New), false)
        );
        assertTrue((paer.getMandateState(mNew).cfg & paer.FLAG_SLASHED()) != 0);

        bytes32 mPol = _registerR1Mandate(PK_R1_ROOT + 70, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, _defaultGuard(100, 1_000), bytes32("POL-VIOL"));
        IPAER.ExecutionReceipt memory rHonest = _buildReceipt(mPol, 1, _genesisHead(mPol), keccak256("ok"), keccak256("d"), 80, 0x03, 0x00, bytes32(0));
        bytes memory sigHonest = _signP256(PK_R1_ROOT + 70, _receiptDigest(rHonest), false);
        vm.expectRevert(IPAER.FraudProofInvalid.selector);
        paer.challengePolicyViolationReceipt(rHonest, sigHonest);

        IPAER.ExecutionReceipt memory rViol = _buildReceipt(mPol, 1, _genesisHead(mPol), keccak256("over"), keccak256("d"), 250, 0x03, 0x00, bytes32(0));
        paer.challengePolicyViolationReceipt(rViol, _signP256(PK_R1_ROOT + 70, _receiptDigest(rViol), false));
        assertTrue((paer.getMandateState(mPol).cfg & paer.FLAG_SLASHED()) != 0);
    }

    // =========================================================================
    // 5. Key Rotation, Pause, Revocation & Ecosystem Bridges (7710, 8004, IDESTA)
    // =========================================================================

    function test_KeyRotation_MandatoryDualSig_RotatedAncestorBudgetSync_Pause_And_Revoke() public {
        (IPAER.PolicyLeaf[] memory leaves, bytes32 polRoot) = _defaultFourLeafPolicy();
        bytes32 rootId = _registerR1Mandate(PK_R1_ROOT, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, _defaultGuard(500, 1_000), bytes32("ROT-ANC"));

        IPAER.AttenuateParams memory pChild = IPAER.AttenuateParams({
            parentMandateId: rootId,
            childAlg: 0x02,
            childCfgFlags: STD_LOCKS,
            childPkEncoded: _encodeP256PubKey(PK_R1_ROOT + 80),
            childCounterparty: address(0),
            childLeafMask: 0x02,
            childGuard: _defaultGuard(300, 600),
            salt: bytes32("CHILD-PRE-ROT")
        });
        bytes32 childId = paer.attenuateMandate(pChild, _signAttenuation(PK_R1_ROOT, 0, pChild));

        bytes memory newPk = _encodeP256PubKey(PK_R1_ROOT + 81);
        bytes32 rotSalt = bytes32("ROOT-ROT-1");
        bytes32 rotDig = _rotationDigest(rootId, 0, 0x02, false, keccak256(newPk), rotSalt);
        bytes memory bogusDual = abi.encode(
            _signP256(PK_R1_ROOT, rotDig, false),
            _signP256(PK_R1_ROOT, rotDig, false)
        );
        vm.expectRevert();
        paer.rotateAgentKey(rootId, 0x02, false, newPk, rotSalt, bogusDual);

        bytes32 rootRotId = _rotateR1ToR1(rootId, 0, PK_R1_ROOT, PK_R1_ROOT + 81, rotSalt);

        bytes memory xfer250 = abi.encodeCall(IERC20Minimal.transfer, (supplierEOA, 250e6));
        IPAER.ActionIntent memory iChild = _mkIntent(childId, 1, _genesisHead(childId), address(usdc), 0, xfer250, 250e6, 0);
        paer.executeWithReceipt(
            iChild, leaves[1], _policyProof(leaves, 1), xfer250, _signP256(PK_R1_ROOT + 80, _intentDigest(iChild), false), "", ""
        );
        assertEq(paer.getMandateState(rootRotId).cumSpend, 250);

        vm.prank(principalEOA);
        paer.setMandatePause(rootRotId, true);

        IPAER.ActionIntent memory iChild2 = _mkIntent(
            childId,
            2,
            bytes32(bytes12(_intentHeadAfter(iChild, leaves[1], IERC20Minimal.transfer.selector, 250e6, 0, 250))),
            address(usdc),
            0,
            xfer250,
            250e6,
            0
        );
        bytes memory sigChild2 = _signP256(PK_R1_ROOT + 80, _intentDigest(iChild2), false);
        bytes32[] memory proof1 = _policyProof(leaves, 1);
        uint32 pausedRootCfg = paer.getMandateState(rootRotId).cfg;
        vm.expectRevert(
            abi.encodeWithSelector(IPAER.AncestorMandateNotLive.selector, rootRotId, pausedRootCfg)
        );
        paer.executeWithReceipt(iChild2, leaves[1], proof1, xfer250, sigChild2, "", "");

        vm.prank(principalEOA);
        paer.setMandatePause(rootRotId, false);

        bytes32 revDig = _revocationDigest(childId, 0x07, 1);
        paer.revokeMandate(childId, 0x07, _signP256(PK_R1_ROOT + 80, revDig, false));
        assertEq(paer.getMandateState(childId).cfg & paer.FLAG_ACTIVE(), 0);
    }

    function test_Adapter_ERC7710ReceiptEnforcer_EndToEnd_RotationSurvival_And_ModeGuard() public {
        (IPAER.PolicyLeaf[] memory leaves, bytes32 polRoot) = _defaultFourLeafPolicy();
        bytes32 mId = _registerR1Mandate(PK_R1_ROOT, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, _defaultGuard(500, 5_000), bytes32("7710-ROOT"));
        bytes32 rotRoot = paer.rotationRootOf(mId);
        bytes memory terms = abi.encode(rotRoot);

        bytes memory innerSwap = abi.encodeCall(
            MockDirectSwapPool.swapExact,
            (address(vault), usdc, weth, 120e6, 0.06 ether)
        );
        bytes memory execCalldata = abi.encodePacked(address(swapPool), uint256(0), innerSwap);

        IPAER.ActionIntent memory i1 = _mkIntent(mId, 1, _genesisHead(mId), address(swapPool), 0, innerSwap, 120e6, 0.05 ether);
        bytes memory args1 = abi.encode(
            _toCompact(i1),
            leaves[0],
            _policyProof(leaves, 0),
            _signP256(PK_R1_ROOT, _intentDigest(i1), false)
        );

        bytes32 delegateMode = bytes32(uint256(0x00ff) << 240);
        vm.expectRevert(abi.encodeWithSelector(ERC7710ReceiptEnforcer.UnsupportedExecutionMode.selector, delegateMode));
        delMgr.redeemSingle(enforcer7710, terms, args1, delegateMode, execCalldata, keccak256("del-1"), address(vault));

        delMgr.redeemSingle(enforcer7710, terms, args1, bytes32(0), execCalldata, keccak256("del-1"), address(vault));
        assertEq(paer.getMandateState(mId).seq, 1);
        assertEq(paer.getMandateState(mId).cumSpend, 120);

        bytes32 h1 = bytes32(bytes12(_intentHeadAfter(i1, leaves[0], MockDirectSwapPool.swapExact.selector, 120e6, 0.06 ether, 120)));
        bytes32 mRot = _rotateR1ToR1(mId, 1, PK_R1_ROOT, PK_R1_ROOT + 90, bytes32("7710-ROT"));

        IPAER.ActionIntent memory i2 = _mkIntent(mRot, 2, h1, address(swapPool), 0, innerSwap, 120e6, 0.05 ether);
        bytes memory args2 = abi.encode(
            _toCompact(i2),
            leaves[0],
            _policyProof(leaves, 0),
            _signP256(PK_R1_ROOT + 90, _intentDigest(i2), false)
        );
        delMgr.redeemSingle(enforcer7710, terms, args2, bytes32(0), execCalldata, keccak256("del-1"), address(vault));
        assertEq(paer.getMandateState(mRot).seq, 2);
        assertEq(paer.getMandateState(mRot).cumSpend, 240);
    }

    function test_Adapter_ERC8004ReceiptValidator_10Rotations_GradedScore_And_AntiDilutionFailedSettle() public {
        (, bytes32 polRoot) = _defaultFourLeafPolicy();
        uint256 curPk = PK_R1_ROOT + 100;
        IPAER.MandateGuard memory g = _defaultGuard(100, 10_000);
        g.maxBreaches = 50;

        bytes32 curId = _registerR1Mandate(curPk, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, g, bytes32("8004-INIT"));
        bytes32 rotRoot = paer.rotationRootOf(curId);
        vm.prank(principalEOA);
        validator8004.configureLineageAgent(curId, 42, address(this));
        bytes32 prev = _genesisHead(curId);
        bytes32 firstId = curId;

        for (uint256 step = 1; step <= 4; ++step) {
            IPAER.ExecutionReceipt memory r = _buildReceipt(
                curId, uint64(step), prev, keccak256(abi.encodePacked("w1-", step)), keccak256("d"), 10, 0x03, 0x00, bytes32(0)
            );
            paer.anchorReceipt(r, prev, _signP256(curPk, _receiptDigest(r), false), "", "");
            prev = bytes32(bytes12(r.receiptHead));

            uint256 rots = (step == 2) ? 2 : (step == 4 ? 8 : 0);
            for (uint256 k = 0; k < rots; ++k) {
                uint256 nextPk = curPk + 1;
                curId = _rotateR1ToR1(curId, uint64(step), curPk, nextPk, keccak256(abi.encodePacked("rot-", step, k)));
                curPk = nextPk;
            }
        }

        vm.expectRevert();
        validator8004.submitCheckpointValidation(firstId, 42, keccak256("req-0"), "ipfs://v0", "paer-v1");

        vm.expectRevert(abi.encodeWithSelector(ERC8004ReceiptValidator.WindowCompliant.selector, rotRoot, uint8(100)));
        validator8004.settleFailedCheckpoint(curId, 42, keccak256("req-grief"), "ipfs://grief", "paer-v1");

        bytes32 req1 = keccak256("req-1");
        (uint8 score1, ) = validator8004.submitCheckpointValidation(curId, 42, req1, "ipfs://v1", "paer-v1");
        assertEq(score1, 100);
        (, uint8 regScore1, , , ) = reg8004.records(req1);
        assertEq(regScore1, 100);

        for (uint256 s = 5; s <= 12; ++s) {
            uint8 status = (s == 5) ? 0x02 : 0x03;
            IPAER.ExecutionReceipt memory r = _buildReceipt(
                curId, uint64(s), prev, keccak256(abi.encodePacked("w2-", s)), keccak256("d"), 5, status, 0x00, bytes32(0)
            );
            paer.anchorReceipt(r, prev, _signP256(curPk, _receiptDigest(r), false), "", "");
            prev = bytes32(bytes12(r.receiptHead));
        }
        bytes32 req2 = keccak256("req-2");
        (uint8 score2, ) = validator8004.submitCheckpointValidation(curId, 42, req2, "ipfs://v2", "paer-v1");
        assertEq(score2, 75);

        for (uint256 s = 13; s <= 14; ++s) {
            IPAER.ExecutionReceipt memory r = _buildReceipt(
                curId, uint64(s), prev, keccak256(abi.encodePacked("w3-", s)), keccak256("d"), 0, 0x02, 0x00, bytes32(0)
            );
            paer.anchorReceipt(r, prev, _signP256(curPk, _receiptDigest(r), false), "", "");
            prev = bytes32(bytes12(r.receiptHead));
        }
        vm.expectRevert();
        validator8004.submitCheckpointValidation(curId, 42, keccak256("req-3-fail"), "ipfs://v3", "paer-v1");

        bytes32 req3 = keccak256("req-3-settle");
        validator8004.settleFailedCheckpoint(curId, 42, req3, "ipfs://v3-fail", "paer-v1");
        (, uint8 regScore3, , , ) = reg8004.records(req3);
        assertEq(regScore3, 0);
        (, , , uint32 failCnt, uint64 passCnt, ) = validator8004.lastCheckpoint(rotRoot);
        assertEq(failCnt, 1);
        assertEq(passCnt, 2);
    }

    function test_Composability_IDESTAColdChainEscrowRelease() public {
        MockDESTARegistry mockDesta = new MockDESTARegistry();
        MockERC20 milestoneToken = new MockERC20("ColdChain Milestone", 6);
        MockColdChainEscrow escrow = new MockColdChainEscrow(mockDesta, usdc, milestoneToken);
        usdc.setPool(address(escrow), true);

        IPAER.PolicyLeaf[] memory leaves = new IPAER.PolicyLeaf[](1);
        leaves[0] = IPAER.PolicyLeaf({
            leafIdx: 0,
            target: address(escrow),
            selector: MockColdChainEscrow.settleColdChainDelivery.selector,
            spendAsset: address(usdc),
            returnAsset: address(milestoneToken),
            recipient: supplierEOA,
            leafMaxCap: 1_000,
            leafMinReturnBps: 10_000,
            leafFlags: 0x000E
        });
        bytes32 polRoot = _policyMerkleRoot(leaves);
        bytes32 mId = _registerR1Mandate(PK_R1_ROOT, 6, STD_LOCKS, principalEOA, polRoot, 0x01, _defaultGuard(1_000, 5_000), bytes32("DESTA-PAER"));

        bytes32 sensorId = keccak256("REEFER-CONTAINER-01");
        bytes memory settleCall = abi.encodeCall(
            MockColdChainEscrow.settleColdChainDelivery,
            (supplierEOA, sensorId, 10, 500e6)
        );
        IPAER.ActionIntent memory intent = _mkIntent(mId, 1, _genesisHead(mId), address(escrow), 0, settleCall, 500e6, 500e6);
        bytes memory sig = _signP256(PK_R1_ROOT, _intentDigest(intent), false);
        bytes32[] memory emptyProof = new bytes32[](0);

        mockDesta.setDeviceState(sensorId, bytes12(keccak256("h10")), 12, 2, 1, 0x02);
        vm.expectRevert(
            abi.encodeWithSelector(MockColdChainEscrow.TelemetrySLABreach.selector, sensorId, uint40(12), uint40(1), uint32(0x02))
        );
        paer.executeWithReceipt(intent, leaves[0], emptyProof, settleCall, sig, "", "");

        mockDesta.setDeviceState(sensorId, bytes12(keccak256("h12-clean")), 12, 0, 0, 0x02);
        paer.executeWithReceipt(intent, leaves[0], emptyProof, settleCall, sig, "", "");

        assertEq(usdc.balanceOf(supplierEOA), 500e6);
        assertEq(milestoneToken.balanceOf(address(vault)), 500e6);
        assertEq(paer.getMandateState(mId).cumSpend, 500);
    }

    function test_VerifyPolicyCapability_Depth8MerkleTree_And_LeafMask() public view {
        IPAER.PolicyLeaf[] memory leaves = new IPAER.PolicyLeaf[](256);
        for (uint256 i = 0; i < 256; ++i) {
            leaves[i] = IPAER.PolicyLeaf({
                leafIdx: uint16(i),
                target: address(uint160(0x1000 + i)),
                selector: bytes4(uint32(0xabcdef00 + i)),
                spendAsset: address(usdc),
                returnAsset: address(0),
                recipient: supplierEOA,
                leafMaxCap: uint64(100 + i),
                leafMinReturnBps: 0,
                leafFlags: 0x0004
            });
        }
        bytes32 root = _policyMerkleRoot(leaves);
        bytes32[] memory proof173 = _policyProof(leaves, 173);

        uint256 maskEnabled = uint256(1) << 173;
        assertTrue(paer.verifyPolicyCapability(root, maskEnabled, leaves[173], proof173));
        assertFalse(paer.verifyPolicyCapability(root, 0, leaves[173], proof173));
        assertFalse(paer.verifyPolicyCapability(root, type(uint256).max, leaves[172], proof173));
    }

    // =========================================================================
    // 6. Canonical Worked Vector (N = 4 Autonomous Session)
    // =========================================================================

    function test_WorkedVector_AutonomousSession_N4() public {
        (IPAER.PolicyLeaf[] memory leaves, bytes32 polRoot) = _defaultFourLeafPolicy();
        bytes32 mId = _registerR1Mandate(
            PK_R1_ROOT,
            6,
            STD_LOCKS,
            principalEOA,
            polRoot,
            0x0f,
            _defaultGuard(500, 2_000),
            bytes32("PAER-SESSION-01")
        );
        bytes32 h0 = _rawGenesisHead(mId);
        bytes32 p0 = bytes32(bytes12(h0));

        bytes memory swapCall = abi.encodeCall(
            MockDirectSwapPool.swapExact,
            (address(vault), usdc, weth, 200e6, 0.102 ether)
        );
        IPAER.ActionIntent memory s1 = IPAER.ActionIntent({
            mandateId: mId,
            seq: 1,
            prevReceiptHead: p0,
            intentHash: keccak256("session01:step1:dex-swap"),
            target: address(swapPool),
            callValue: 0,
            calldataHash: keccak256(swapCall),
            maxRawOutflow: 200e6,
            minRawReturn: 0.100 ether,
            daMode: 0x02,
            daCommitment: sha256("cidv1:step1:mcp-trace")
        });
        paer.executeWithReceipt(
            s1, leaves[0], _policyProof(leaves, 0), swapCall, _signP256(PK_R1_ROOT, _intentDigest(s1), false), "", ""
        );
        bytes32 h1 = _intentHeadAfter(s1, leaves[0], MockDirectSwapPool.swapExact.selector, 200e6, 0.102 ether, 200);
        bytes32 p1 = bytes32(bytes12(h1));

        bytes memory appCall = abi.encodeCall(IERC20Minimal.approve, (address(swapPool), 150e6));
        bytes memory daStep2 = bytes('{"step":2,"allowance_usdc":150}');
        IPAER.ActionIntent memory s2 = IPAER.ActionIntent({
            mandateId: mId,
            seq: 2,
            prevReceiptHead: p1,
            intentHash: keccak256("session01:step2:bounded-approve"),
            target: address(usdc),
            callValue: 0,
            calldataHash: keccak256(appCall),
            maxRawOutflow: 150e6,
            minRawReturn: 0,
            daMode: 0x01,
            daCommitment: keccak256(daStep2)
        });
        paer.executeWithReceipt(
            s2, leaves[3], _policyProof(leaves, 3), appCall, _signP256(PK_R1_ROOT, _intentDigest(s2), false), "", daStep2
        );
        bytes32 h2 = _intentHeadAfter(s2, leaves[3], IERC20Minimal.approve.selector, 150e6, 0, 150);
        bytes32 p2 = bytes32(bytes12(h2));

        IPAER.ExecutionReceipt memory r3 = _buildReceipt(
            mId,
            3,
            p2,
            keccak256("session01:step3:x402-inference"),
            keccak256("x402:200-OK:25usdc"),
            25,
            0x03,
            0x02,
            sha256("cidv1:step3:x402-receipt")
        );
        paer.anchorReceipt(r3, p2, _signP256(PK_R1_ROOT, _receiptDigest(r3), false), "", "");
        bytes32 h3 = r3.receiptHead;
        bytes32 p3 = bytes32(bytes12(h3));

        IPAER.ExecutionReceipt memory r4 = _buildReceipt(
            mId,
            4,
            p3,
            keccak256("session01:step4:quote-slippage-abort"),
            keccak256("aborted:quote_bps<9800"),
            0,
            0x02,
            0x00,
            bytes32(0)
        );
        bytes32 zeta4 = _receiptDigest(r4);
        paer.anchorReceipt(r4, p3, _signP256(PK_R1_ROOT, zeta4, false), "", "");

        IPAER.PackedMandateState memory fin = paer.getMandateState(mId);
        assertEq(fin.seq, 4);
        assertEq(fin.cumSpend, 375);
        assertEq(fin.breachCount, 1);
        assertEq(fin.head96, bytes12(r4.receiptHead));

        console2.log("PAER_WORKED_MANDATE_ID:");
        console2.logBytes32(mId);
        console2.log("PAER_WORKED_POLICY_ROOT:");
        console2.logBytes32(polRoot);
        console2.log("PAER_WORKED_H0:");
        console2.logBytes32(h0);
        console2.log("PAER_WORKED_H1:");
        console2.logBytes32(h1);
        console2.log("PAER_WORKED_H4:");
        console2.logBytes32(r4.receiptHead);
        console2.log("PAER_WORKED_ZETA4:");
        console2.logBytes32(zeta4);
    }

    // =========================================================================
    // 7. Property Fuzzing Suites (3 x 1,000 = 3,000 Runs)
    // =========================================================================

    function testFuzz_P256LowSAndHighSRejection(uint256 rawKeySeed, bytes32 intentSeed) public {
        uint256 pk = (rawKeySeed % (R1_N - 2)) + 1;
        if (pk >= PK_R1_ROOT && pk <= PK_R1_ROOT + 200) pk += 500;

        (, bytes32 polRoot) = _defaultFourLeafPolicy();
        bytes32 mId = _registerR1Mandate(pk, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, _defaultGuard(500, 5_000), intentSeed);
        bytes32 h0 = _genesisHead(mId);

        IPAER.ExecutionReceipt memory r = _buildReceipt(mId, 1, h0, intentSeed, keccak256(abi.encodePacked(intentSeed)), 10, 0x03, 0x00, bytes32(0));
        bytes32 dig = _receiptDigest(r);
        bytes memory lowSig = _signP256(pk, dig, false);

        bytes32 rVal;
        uint256 sVal;
        assembly ("memory-safe") {
            rVal := mload(add(lowSig, 0x20))
            sVal := mload(add(lowSig, 0x40))
        }
        assertTrue(sVal > 0 && sVal <= R1_HALF_N);

        bytes memory highSig = abi.encodePacked(rVal, bytes32(R1_N - sVal));
        vm.expectRevert(abi.encodeWithSelector(IPAER.InvalidSignature.selector, mId, uint8(0x02)));
        paer.anchorReceipt(r, h0, highSig, "", "");

        paer.anchorReceipt(r, h0, lowSig, "", "");
        assertEq(paer.getMandateState(mId).seq, 1);
    }

    function testFuzz_PackedStateAndGuardRoundtrip(
        uint64 maxPerAct,
        uint64 extraCum,
        uint32 validAfterSeed,
        uint32 durSeed,
        uint16 minBps,
        uint16 maxBr,
        uint16 pFlags
    ) public {
        uint64 effPer = maxPerAct == 0 ? 1 : (maxPerAct > 1e15 ? uint64(1e15) : maxPerAct);
        uint64 effCum = effPer + (extraCum % 1e15);
        uint40 vAfter = uint40(validAfterSeed);
        uint40 vUntil = vAfter + uint40(durSeed) + 1;
        uint16 effBps = minBps % 10_001;

        IPAER.MandateGuard memory g = IPAER.MandateGuard({
            maxPerAction: effPer,
            maxCumSpend: effCum,
            validAfter: vAfter,
            validUntil: vUntil,
            minReturnBps: effBps,
            maxBreaches: maxBr,
            policyFlags: pFlags
        });

        (, bytes32 polRoot) = _defaultFourLeafPolicy();
        uint256 pk = (uint256(keccak256(abi.encode(effPer, effCum, vAfter, maxBr))) % (R1_N - 10_000)) + 5_000;
        bytes32 mId = _registerR1Mandate(pk, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, g, bytes32(uint256(pk)));

        IPAER.MandateGuard memory u = paer.getMandateGuard(mId);
        assertEq(u.maxPerAction, g.maxPerAction);
        assertEq(u.maxCumSpend, g.maxCumSpend);
        assertEq(u.validAfter, g.validAfter);
        assertEq(u.validUntil, g.validUntil);
        assertEq(u.minReturnBps, g.minReturnBps);
        assertEq(u.maxBreaches, g.maxBreaches);
        assertEq(u.policyFlags, g.policyFlags);

        IPAER.PackedMandateState memory st = paer.getMandateState(mId);
        assertEq(st.head96, bytes12(_genesisHead(mId)));
        assertEq(st.seq, 0);
        assertEq(st.cumSpend, 0);
        assertEq(st.breachCount, 0);
    }

    function testFuzz_CeilingQuantizationAndSubtreeBudgetConservation(
        uint32 rawDustA,
        uint32 rawDustB,
        uint8 scaleSeed
    ) public {
        uint8 scaleExp = scaleSeed % 7;
        uint256 unit = 10 ** uint256(scaleExp);

        uint256 amtA = (uint256(rawDustA) % (50 * unit)) + 1;
        uint256 amtB = (uint256(rawDustB) % (50 * unit)) + 1;
        uint64 expQA = uint64(((amtA - 1) / unit) + 1);
        uint64 expQB = uint64(((amtB - 1) / unit) + 1);

        (IPAER.PolicyLeaf[] memory leaves, bytes32 polRoot) = _defaultFourLeafPolicy();
        uint256 pkRoot = (uint256(keccak256(abi.encode("ROOT", rawDustA, rawDustB, scaleSeed))) % (R1_N - 50_000)) + 20_000;
        uint256 pkChild = pkRoot + 1;

        bytes32 rootId = _registerR1Mandate(
            pkRoot, scaleExp, STD_LOCKS, principalEOA, polRoot, 0x0f, _defaultGuard(200, 200), bytes32(pkRoot)
        );
        IPAER.AttenuateParams memory pChild = IPAER.AttenuateParams({
            parentMandateId: rootId,
            childAlg: 0x02,
            childCfgFlags: STD_LOCKS,
            childPkEncoded: _encodeP256PubKey(pkChild),
            childCounterparty: address(0),
            childLeafMask: 0x02,
            childGuard: _defaultGuard(100, 100),
            salt: bytes32(pkChild)
        });
        bytes32 childId = paer.attenuateMandate(pChild, _signAttenuation(pkRoot, 0, pChild));

        bytes32[] memory proof1 = _policyProof(leaves, 1);

        bytes memory callA = abi.encodeCall(IERC20Minimal.transfer, (supplierEOA, amtA));
        IPAER.ActionIntent memory iA = _mkIntent(rootId, 1, _genesisHead(rootId), address(usdc), 0, callA, amtA, 0);
        paer.executeWithReceipt(iA, leaves[1], proof1, callA, _signP256(pkRoot, _intentDigest(iA), false), "", "");

        bytes memory callB = abi.encodeCall(IERC20Minimal.transfer, (supplierEOA, amtB));
        IPAER.ActionIntent memory iB = _mkIntent(childId, 1, _genesisHead(childId), address(usdc), 0, callB, amtB, 0);
        paer.executeWithReceipt(iB, leaves[1], proof1, callB, _signP256(pkChild, _intentDigest(iB), false), "", "");

        assertTrue(expQA >= 1 && expQB >= 1);
        assertEq(paer.getMandateState(childId).cumSpend, expQB);
        assertEq(paer.getMandateState(rootId).cumSpend, expQA + expQB);
    }

    // =========================================================================
    // 8. v1.1.0 Security Hardening Suites (M1-M5 & O(1) Active-Lineage Lookup)
    // =========================================================================

    function test_M1_AsyncSybilSubAgentAndMultiStepOverflow_ConvictsAndProtectsHonestReplay() public {
        (, bytes32 polRoot) = _defaultFourLeafPolicy();
        bytes32 rootId = _registerR1Mandate(
            PK_R1_ROOT + 300, 6, STD_LOCKS, address(slashVault), polRoot, 0x0f, _defaultGuard(1_000, 1_000), bytes32("M1-ROOT")
        );
        slashVault.postBond{value: 2 ether}(rootId);

        IPAER.AttenuateParams memory p1 = IPAER.AttenuateParams({
            parentMandateId: rootId,
            childAlg: 0x02,
            childCfgFlags: STD_LOCKS,
            childPkEncoded: _encodeP256PubKey(PK_R1_ROOT + 301),
            childCounterparty: address(0),
            childLeafMask: 0x02,
            childGuard: _defaultGuard(1_000, 1_000),
            salt: bytes32("M1-C1")
        });
        bytes32 c1 = paer.attenuateMandate(p1, _signAttenuation(PK_R1_ROOT + 300, 0, p1));

        IPAER.AttenuateParams memory p2 = p1;
        p2.childPkEncoded = _encodeP256PubKey(PK_R1_ROOT + 302);
        p2.salt = bytes32("M1-C2");
        bytes32 c2 = paer.attenuateMandate(p2, _signAttenuation(PK_R1_ROOT + 300, 0, p2));

        bytes32 h0C1 = _genesisHead(c1);
        IPAER.ExecutionReceipt memory rC1 = _buildReceipt(c1, 1, h0C1, keccak256("c1"), keccak256("d1"), 1_000, 0x03, 0x00, bytes32(0));
        bytes memory sigC1 = _signP256(PK_R1_ROOT + 301, _receiptDigest(rC1), false);
        paer.anchorReceipt(rC1, h0C1, sigC1, "", "");

        vm.expectRevert(IPAER.FraudProofInvalid.selector);
        paer.challengePolicyViolationReceipt(rC1, sigC1);

        bytes32 h0C2 = _genesisHead(c2);
        IPAER.ExecutionReceipt memory rC2 = _buildReceipt(c2, 1, h0C2, keccak256("c2"), keccak256("d2"), 1_000, 0x03, 0x00, bytes32(0));
        bytes memory sigC2 = _signP256(PK_R1_ROOT + 302, _receiptDigest(rC2), false);

        vm.expectRevert(abi.encodeWithSelector(IPAER.SpendCapExceeded.selector, rootId, uint256(2_000), uint256(1_000)));
        paer.anchorReceipt(rC2, h0C2, sigC2, "", "");

        vm.prank(challengerEOA);
        paer.challengePolicyViolationReceipt(rC2, sigC2);
        assertTrue((paer.getMandateState(rootId).cfg & paer.FLAG_SLASHED()) != 0);
        assertTrue((paer.getMandateState(c2).cfg & paer.FLAG_SLASHED()) != 0);
    }

    function test_M2_PerLeafCustomScale_MixedDecimals_USDC_DAI_WeightedETH() public {
        MockERC20 dai = new MockERC20("Dai Stablecoin", 18);
        dai.mint(address(vault), 1_000_000 ether);

        IPAER.PolicyLeaf[] memory leaves = new IPAER.PolicyLeaf[](4);
        leaves[0] = IPAER.PolicyLeaf(0, address(usdc), IERC20Minimal.transfer.selector, address(usdc), address(0), supplierEOA, 500, 0, 0x0004);
        leaves[1] = IPAER.PolicyLeaf(1, address(dai), IERC20Minimal.transfer.selector, address(dai), address(0), supplierEOA, 500, 0, uint16(0x0014) | (uint16(18) << 8));
        leaves[2] = IPAER.PolicyLeaf(2, supplierEOA, bytes4(0), address(0), address(0), supplierEOA, 500, 0, uint16(0x0010) | (uint16(15) << 8) | (uint16(2) << 13));
        leaves[3] = IPAER.PolicyLeaf(3, address(usdc), IERC20Minimal.transfer.selector, address(usdc), address(0), supplierEOA, 500, 0, 0x0014);

        bytes32 polRoot = _policyMerkleRoot(leaves);
        bytes32 mId = _registerR1Mandate(PK_R1_ROOT + 310, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, _defaultGuard(500, 1_000), bytes32("M2-SCALE"));

        bytes memory cdUsdc = abi.encodeCall(IERC20Minimal.transfer, (supplierEOA, 100e6));
        IPAER.ActionIntent memory i1 = _mkIntent(mId, 1, _genesisHead(mId), address(usdc), 0, cdUsdc, 100e6, 0);
        paer.executeWithReceipt(i1, leaves[0], _policyProof(leaves, 0), cdUsdc, _signP256(PK_R1_ROOT + 310, _intentDigest(i1), false), "", "");
        assertEq(paer.getMandateState(mId).cumSpend, 100);

        bytes32 p1 = bytes32(bytes12(_intentHeadAfter(i1, leaves[0], IERC20Minimal.transfer.selector, 100e6, 0, 100)));
        bytes memory cdDai = abi.encodeCall(IERC20Minimal.transfer, (supplierEOA, 250 ether + 1));
        IPAER.ActionIntent memory i2 = _mkIntent(mId, 2, p1, address(dai), 0, cdDai, 251 ether, 0);
        paer.executeWithReceipt(i2, leaves[1], _policyProof(leaves, 1), cdDai, _signP256(PK_R1_ROOT + 310, _intentDigest(i2), false), "", "");
        assertEq(paer.getMandateState(mId).cumSpend, 351);

        bytes32 p2 = bytes32(bytes12(_intentHeadAfter(i2, leaves[1], IERC20Minimal.transfer.selector, 250 ether + 1, 0, 251)));
        IPAER.ActionIntent memory i3 = _mkIntent(mId, 3, p2, supplierEOA, 0.1 ether, "", 0.1 ether, 0);
        paer.executeWithReceipt(i3, leaves[2], _policyProof(leaves, 2), "", _signP256(PK_R1_ROOT + 310, _intentDigest(i3), false), "", "");
        assertEq(paer.getMandateState(mId).cumSpend, 651);
    }

    function test_M4_Canonical96BitPredecessor_RejectsDirtyLower160Bits_AndIsomorphicBatch() public {
        (, bytes32 polRoot) = _defaultFourLeafPolicy();
        bytes32 mSingle = _registerR1Mandate(PK_R1_ROOT + 320, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, _defaultGuard(100, 1_000), bytes32("M4-S"));
        bytes32 mBatch  = _registerR1Mandate(PK_R1_ROOT + 321, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, _defaultGuard(100, 1_000), bytes32("M4-B"));

        bytes32 cleanPrev = _genesisHead(mSingle);
        bytes32 dirtyPrev = cleanPrev | bytes32(uint256(1));
        IPAER.ExecutionReceipt memory rDirty = _buildReceipt(mSingle, 1, cleanPrev, keccak256("i"), keccak256("d"), 10, 0x03, 0x00, bytes32(0));
        bytes memory sigDirty = _signP256(PK_R1_ROOT + 320, _receiptDigest(rDirty), false);

        vm.expectRevert(abi.encodeWithSelector(IPAER.InvalidReceiptHead.selector, cleanPrev, dirtyPrev));
        paer.anchorReceipt(rDirty, dirtyPrev, sigDirty, "", "");

        bytes32 prevB = _genesisHead(mBatch);
        IPAER.ExecutionReceipt[] memory batch = new IPAER.ExecutionReceipt[](4);
        bytes[] memory sigs = new bytes[](4);
        bytes[] memory cp = new bytes[](0);
        bytes[] memory aux = new bytes[](4);
        bytes32 curB = prevB;
        for (uint64 k = 1; k <= 4; ++k) {
            batch[k - 1] = _buildReceipt(mBatch, k, curB, keccak256(abi.encode(k)), keccak256("d"), 10, 0x03, 0x00, bytes32(0));
            sigs[k - 1] = _signP256(PK_R1_ROOT + 321, _receiptDigest(batch[k - 1]), false);
            aux[k - 1] = "";
            curB = bytes32(bytes12(batch[k - 1].receiptHead));
        }
        paer.anchorReceiptBatch(batch, prevB, sigs, cp, aux);
        assertEq(paer.getMandateState(mBatch).head96, bytes12(batch[3].receiptHead));
    }

    function test_M5_Expanded16IndirectSelectors_AndBoundedApproveMaxOutflow() public {
        bytes4[9] memory addedSels = [
            bytes4(0x8fcbaf0c),
            bytes4(0x2a2d80d1),
            bytes4(0xedd9444b),
            bytes4(0x137c29fe),
            bytes4(0xfe8ec1a7),
            bytes4(0x558a7297),
            bytes4(0x959b8c3f),
            bytes4(0xc04a8a10),
            bytes4(0x0b52d558)
        ];

        for (uint256 i = 0; i < addedSels.length; ++i) {
            IPAER.PolicyLeaf[] memory lvs = new IPAER.PolicyLeaf[](1);
            lvs[0] = IPAER.PolicyLeaf(0, address(usdc), addedSels[i], address(usdc), address(0), supplierEOA, 500, 0, 0x0001);
            bytes32 root = _policyMerkleRoot(lvs);
            bytes32 mId = _registerR1Mandate(PK_R1_ROOT + 330 + i, 6, STD_LOCKS, principalEOA, root, 0x01, _defaultGuard(500, 1_000), bytes32(uint256(330 + i)));
            bytes memory cd = abi.encodePacked(addedSels[i], bytes32(uint256(uint160(supplierEOA))), uint256(100e6));
            IPAER.ActionIntent memory intent = _mkIntent(mId, 1, _genesisHead(mId), address(usdc), 0, cd, 100e6, 0);
            bytes32[] memory emptyProof = new bytes32[](0);
            bytes memory sig = _signP256(PK_R1_ROOT + 330 + i, _intentDigest(intent), false);
            vm.expectRevert(abi.encodeWithSelector(IPAER.IndirectAuthorityBlocked.selector, addedSels[i]));
            paer.executeWithReceipt(intent, lvs[0], emptyProof, cd, sig, "", "");
        }

        (IPAER.PolicyLeaf[] memory leaves, bytes32 polRoot) = _defaultFourLeafPolicy();
        bytes32 mApp = _registerR1Mandate(PK_R1_ROOT + 345, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, _defaultGuard(500, 2_000), bytes32("M5-APP"));
        vm.prank(address(vault));
        usdc.approve(address(swapPool), 500e6);

        bytes memory app400 = abi.encodeCall(IERC20Minimal.approve, (address(swapPool), 400e6));
        IPAER.ActionIntent memory iOver = _mkIntent(mApp, 1, _genesisHead(mApp), address(usdc), 0, app400, 10e6, 0);
        bytes32[] memory p3 = _policyProof(leaves, 3);
        bytes memory sigOver = _signP256(PK_R1_ROOT + 345, _intentDigest(iOver), false);
        vm.expectRevert(abi.encodeWithSelector(IPAER.OutflowExceedsIntentBound.selector, 400e6, 10e6));
        paer.executeWithReceipt(iOver, leaves[3], p3, app400, sigOver, "", "");
    }

    function test_O1_ActiveMandateLookup_RotatedRootAndChildSync() public {
        (IPAER.PolicyLeaf[] memory leaves, bytes32 polRoot) = _defaultFourLeafPolicy();
        uint256 pkCur = PK_R1_ROOT + 360;
        bytes32 root0 = _registerR1Mandate(pkCur, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, _defaultGuard(500, 5_000), bytes32("O1-R0"));

        IPAER.AttenuateParams memory pChild = IPAER.AttenuateParams({
            parentMandateId: root0,
            childAlg: 0x02,
            childCfgFlags: STD_LOCKS,
            childPkEncoded: _encodeP256PubKey(PK_R1_ROOT + 399),
            childCounterparty: address(0),
            childLeafMask: 0x02,
            childGuard: _defaultGuard(500, 1_000),
            salt: bytes32("O1-CHILD")
        });
        bytes32 child = paer.attenuateMandate(pChild, _signAttenuation(pkCur, 0, pChild));

        bytes32 curRoot = root0;
        for (uint256 r = 0; r < 16; ++r) {
            uint256 nextPk = pkCur + 1;
            curRoot = _rotateR1ToR1(curRoot, 0, pkCur, nextPk, bytes32(uint256(500 + r)));
            pkCur = nextPk;
        }
        assertEq(paer.activeMandateOf(root0), curRoot);

        bytes memory xfer100 = abi.encodeCall(IERC20Minimal.transfer, (supplierEOA, 100e6));
        IPAER.ActionIntent memory ic = _mkIntent(child, 1, _genesisHead(child), address(usdc), 0, xfer100, 100e6, 0);
        paer.executeWithReceipt(ic, leaves[1], _policyProof(leaves, 1), xfer100, _signP256(PK_R1_ROOT + 399, _intentDigest(ic), false), "", "");
        assertEq(paer.getMandateState(curRoot).cumSpend, 100);
    }

    function test_M3_ERC8004_DuplicateRequestBlocked_AndAutoPausedShortWindowFailedSettle() public {
        (, bytes32 polRoot) = _defaultFourLeafPolicy();
        IPAER.MandateGuard memory g = _defaultGuard(100, 1_000);
        g.maxBreaches = 0;

        bytes32 mId = _registerR1Mandate(PK_R1_ROOT + 410, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, g, bytes32("M3-8004"));
        bytes32 h0 = _genesisHead(mId);
        IPAER.ExecutionReceipt memory r1 = _buildReceipt(mId, 1, h0, keccak256("b1"), keccak256("d1"), 0, 0x02, 0x00, bytes32(0));
        paer.anchorReceipt(r1, h0, _signP256(PK_R1_ROOT + 410, _receiptDigest(r1), false), "", "");
        assertTrue((paer.getMandateState(mId).cfg & paer.FLAG_PAUSED()) != 0);

        bytes32 req = keccak256("short-halted-breach-window");
        validator8004.settleFailedCheckpoint(mId, 99, req, "ipfs://fail", "paer-v1");
        (, uint8 score, , , ) = reg8004.records(req);
        assertEq(score, 0);

        vm.expectRevert(abi.encodeWithSelector(ERC8004ReceiptValidator.DuplicateRequest.selector, req));
        validator8004.settleFailedCheckpoint(mId, 99, req, "ipfs://fail-dup", "paer-v1");
    }

    function test_F1_ERC8004_LineageBinding_BlocksFrontRunSteal_And_DefeatsSelfLaundering() public {
        (, bytes32 polRoot) = _defaultFourLeafPolicy();
        IPAER.MandateGuard memory g = _defaultGuard(100, 10_000);
        g.maxBreaches = 10;

        uint256 pk = PK_R1_ROOT + 420;
        bytes32 mId = _registerR1Mandate(pk, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, g, bytes32("F1-8004"));
        bytes32 rotRoot = paer.rotationRootOf(mId);

        address attacker = makeAddr("mevAttacker");
        vm.prank(attacker);
        vm.expectRevert(
            abi.encodeWithSelector(ERC8004ReceiptValidator.UnauthorizedCheckpointCaller.selector, attacker)
        );
        validator8004.configureLineageAgent(mId, 777, attacker);

        vm.prank(principalEOA);
        validator8004.configureLineageAgent(mId, 42, address(this));

        bytes32 prev = _genesisHead(mId);
        for (uint64 s = 1; s <= 2; ++s) {
            IPAER.ExecutionReceipt memory r = _buildReceipt(
                mId, s, prev, keccak256(abi.encodePacked("f1-ok-", s)), keccak256("d"), 5, 0x03, 0x00, bytes32(0)
            );
            paer.anchorReceipt(r, prev, _signP256(pk, _receiptDigest(r), false), "", "");
            prev = bytes32(bytes12(r.receiptHead));
        }

        vm.prank(attacker);
        vm.expectRevert(
            abi.encodeWithSelector(ERC8004ReceiptValidator.UnauthorizedCheckpointCaller.selector, attacker)
        );
        validator8004.submitCheckpointValidation(mId, 42, keccak256("f1-steal"), "ipfs://steal", "paer-v1");

        vm.expectRevert(
            abi.encodeWithSelector(ERC8004ReceiptValidator.AgentIdMismatch.selector, rotRoot, uint256(42), uint256(999))
        );
        validator8004.submitCheckpointValidation(mId, 999, keccak256("f1-wrong-id"), "ipfs://wrong", "paer-v1");

        (uint8 passScore, ) =
            validator8004.submitCheckpointValidation(mId, 42, keccak256("f1-pass-1"), "ipfs://ok", "paer-v1");
        assertEq(passScore, 100);

        for (uint64 s = 3; s <= 4; ++s) {
            IPAER.ExecutionReceipt memory r = _buildReceipt(
                mId, s, prev, keccak256(abi.encodePacked("f1-br-", s)), keccak256("d"), 0, 0x02, 0x00, bytes32(0)
            );
            paer.anchorReceipt(r, prev, _signP256(pk, _receiptDigest(r), false), "", "");
            prev = bytes32(bytes12(r.receiptHead));
        }

        vm.expectRevert(
            abi.encodeWithSelector(ERC8004ReceiptValidator.AgentIdMismatch.selector, rotRoot, uint256(42), uint256(999))
        );
        validator8004.settleFailedCheckpoint(mId, 999, keccak256("f1-dummy-agent"), "ipfs://launder", "paer-v1");

        bytes32 spoofReq = keccak256("f1-spoof-reg-req");
        reg8004.validationRequest(address(validator8004), 999, "ipfs://req-999", spoofReq);
        vm.expectRevert(
            abi.encodeWithSelector(
                ERC8004ReceiptValidator.RequestTargetMismatch.selector, spoofReq, address(validator8004), uint256(999)
            )
        );
        validator8004.settleFailedCheckpoint(mId, 42, spoofReq, "ipfs://launder2", "paer-v1");

        bytes32 dummySelfReq = keccak256("f1-self-frontrun-req");
        reg8004.validationRequest(address(validator8004), 42, "ipfs://self", dummySelfReq);
        validator8004.settleFailedCheckpoint(mId, 42, dummySelfReq, "ipfs://self-fail", "paer-v1");

        bytes32 realCptyReq = keccak256("f1-cpty-req");
        reg8004.validationRequest(address(validator8004), 42, "ipfs://cpty", realCptyReq);
        validator8004.settleFailedCheckpoint(mId, 42, realCptyReq, "ipfs://cpty-fail", "paer-v1");

        (, uint8 cptyScore, , , uint256 updates) = reg8004.records(realCptyReq);
        assertEq(cptyScore, 0);
        assertEq(updates, 1);
        (, , , uint32 failCnt, uint64 passCnt, ) = validator8004.lastCheckpoint(rotRoot);
        assertEq(failCnt, 1);
        assertEq(passCnt, 1);
    }

    function test_F2_ERC7710_BlocksCounterpartyCoSigBypass_And_MalformedDACommitment() public {
        (IPAER.PolicyLeaf[] memory leaves, bytes32 polRoot) = _defaultFourLeafPolicy();
        bytes32[] memory proof0 = _policyProof(leaves, 0);
        bytes memory innerSwap = abi.encodeCall(
            MockDirectSwapPool.swapExact,
            (address(vault), usdc, weth, 100e6, 0.05 ether)
        );
        bytes memory execCalldata = abi.encodePacked(address(swapPool), uint256(0), innerSwap);

        // 1) Mandate with FLAG_REQUIRE_COUNTERPARTY_SIG (0xE000) cannot bypass co-sig via CompactIntent
        {
            bytes32 mCo = _registerR1WithCounterparty(
                PK_R1_ROOT + 430, 6, 0xE000, principalEOA, cpEOA, polRoot, 0x0f, _defaultGuard(500, 5_000), bytes32("F2-COSIG")
            );
            bytes memory termsCo = abi.encode(paer.rotationRootOf(mCo));
            IPAER.ActionIntent memory iCo =
                _mkIntent(mCo, 1, _genesisHead(mCo), address(swapPool), 0, innerSwap, 100e6, 0.04 ether);
            bytes memory argsCo = _encode7710Args(iCo, leaves[0], proof0, PK_R1_ROOT + 430);
            _expect7710Revert(
                termsCo,
                argsCo,
                execCalldata,
                keccak256("del-co"),
                abi.encodeWithSelector(IPAER.InvalidCounterpartySignature.selector, mCo, address(0))
            );
        }

        // 2) Standard single-sig mandate rejects malformed DA modes/commitments in beforeHook
        {
            bytes32 mStd = _registerR1Mandate(
                PK_R1_ROOT + 431, 6, STD_LOCKS, principalEOA, polRoot, 0x0f, _defaultGuard(500, 5_000), bytes32("F2-DA")
            );
            bytes memory termsStd = abi.encode(paer.rotationRootOf(mStd));
            IPAER.ActionIntent memory bad =
                _mkIntent(mStd, 1, _genesisHead(mStd), address(swapPool), 0, innerSwap, 100e6, 0.04 ether);

            bad.daMode = 0x00;
            bad.daCommitment = keccak256("non-zero-on-da-none");
            bytes memory args0 = _encode7710Args(bad, leaves[0], proof0, PK_R1_ROOT + 431);
            _expect7710Revert(
                termsStd,
                args0,
                execCalldata,
                keccak256("del-da0"),
                abi.encodeWithSelector(IPAER.InvalidDACommitment.selector, uint8(0x00), bytes32(0), bad.daCommitment)
            );

            bad.daMode = 0x02;
            bad.daCommitment = bytes32(0);
            bytes memory args2 = _encode7710Args(bad, leaves[0], proof0, PK_R1_ROOT + 431);
            _expect7710Revert(
                termsStd,
                args2,
                execCalldata,
                keccak256("del-da2"),
                abi.encodeWithSelector(IPAER.InvalidDACommitment.selector, uint8(0x02), bytes32(uint256(1)), bytes32(0))
            );
        }
    }

    // =========================================================================
    // Internal Cryptographic, EIP-712 & Merkle Helpers
    // =========================================================================

    function _defaultGuard(uint64 perAction, uint64 cumCap) internal view returns (IPAER.MandateGuard memory) {
        return IPAER.MandateGuard({
            maxPerAction: perAction,
            maxCumSpend: cumCap,
            validAfter: uint40(block.timestamp),
            validUntil: uint40(block.timestamp + 30 days),
            minReturnBps: 0,
            maxBreaches: 3,
            policyFlags: 0
        });
    }

    function _defaultFourLeafPolicy()
        internal
        view
        returns (IPAER.PolicyLeaf[] memory leaves, bytes32 root)
    {
        leaves = new IPAER.PolicyLeaf[](4);
        leaves[0] = IPAER.PolicyLeaf({
            leafIdx: 0,
            target: address(swapPool),
            selector: MockDirectSwapPool.swapExact.selector,
            spendAsset: address(usdc),
            returnAsset: address(weth),
            recipient: address(vault),
            leafMaxCap: 1_000,
            leafMinReturnBps: 0,
            leafFlags: 0x0006
        });
        leaves[1] = IPAER.PolicyLeaf({
            leafIdx: 1,
            target: address(usdc),
            selector: IERC20Minimal.transfer.selector,
            spendAsset: address(usdc),
            returnAsset: address(0),
            recipient: supplierEOA,
            leafMaxCap: 1_000,
            leafMinReturnBps: 0,
            leafFlags: 0x0004
        });
        leaves[2] = IPAER.PolicyLeaf({
            leafIdx: 2,
            target: supplierEOA,
            selector: bytes4(0),
            spendAsset: address(0),
            returnAsset: address(0),
            recipient: supplierEOA,
            leafMaxCap: 1_000,
            leafMinReturnBps: 0,
            leafFlags: 0
        });
        leaves[3] = IPAER.PolicyLeaf({
            leafIdx: 3,
            target: address(usdc),
            selector: IERC20Minimal.approve.selector,
            spendAsset: address(usdc),
            returnAsset: address(0),
            recipient: address(swapPool),
            leafMaxCap: 500,
            leafMinReturnBps: 0,
            leafFlags: 0x0005
        });
        root = _policyMerkleRoot(leaves);
    }

    function _hashPolicyLeaf(IPAER.PolicyLeaf memory l) internal pure returns (bytes32) {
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

    function _policyMerkleRoot(IPAER.PolicyLeaf[] memory leaves) internal pure returns (bytes32) {
        uint256 n = leaves.length;
        bytes32[] memory layer = new bytes32[](n);
        for (uint256 i = 0; i < n; ++i) {
            layer[i] = _hashPolicyLeaf(leaves[i]);
        }
        while (n > 1) {
            uint256 nextN = n / 2;
            bytes32[] memory nextLayer = new bytes32[](nextN);
            for (uint256 i = 0; i < nextN; ++i) {
                nextLayer[i] = keccak256(abi.encodePacked(uint8(0x01), layer[2 * i], layer[2 * i + 1]));
            }
            layer = nextLayer;
            n = nextN;
        }
        return layer[0];
    }

    function _policyProof(IPAER.PolicyLeaf[] memory leaves, uint256 idx)
        internal
        pure
        returns (bytes32[] memory proof)
    {
        uint256 n = leaves.length;
        uint256 depth = 0;
        for (uint256 t = n; t > 1; t >>= 1) ++depth;
        proof = new bytes32[](depth);

        bytes32[] memory layer = new bytes32[](n);
        for (uint256 i = 0; i < n; ++i) layer[i] = _hashPolicyLeaf(leaves[i]);

        uint256 cur = idx;
        for (uint256 lvl = 0; lvl < depth; ++lvl) {
            proof[lvl] = layer[cur ^ 1];
            uint256 nextN = n / 2;
            bytes32[] memory nextLayer = new bytes32[](nextN);
            for (uint256 i = 0; i < nextN; ++i) {
                nextLayer[i] = keccak256(abi.encodePacked(uint8(0x01), layer[2 * i], layer[2 * i + 1]));
            }
            layer = nextLayer;
            n = nextN;
            cur >>= 1;
        }
    }

    function _registerR1Mandate(
        uint256 privKey,
        uint8 scaleExp,
        uint16 cfgFlags,
        address principal,
        bytes32 polRoot,
        uint256 leafMask,
        IPAER.MandateGuard memory guard,
        bytes32 salt
    ) internal returns (bytes32) {
        return paer.registerMandate(
            0x02,
            scaleExp,
            cfgFlags,
            _encodeP256PubKey(privKey),
            principal,
            address(vault),
            address(0),
            polRoot,
            leafMask,
            guard,
            salt
        );
    }

    function _rotateR1ToR1(
        bytes32 oldMandateId,
        uint64 curSeq,
        uint256 oldPk,
        uint256 newPk,
        bytes32 newSalt
    ) internal returns (bytes32) {
        bytes memory newPkEnc = _encodeP256PubKey(newPk);
        bytes32 dig = _rotationDigest(oldMandateId, curSeq, 0x02, false, keccak256(newPkEnc), newSalt);
        bytes memory dualSig = abi.encode(_signP256(oldPk, dig, false), _signP256(newPk, dig, false));
        return paer.rotateAgentKey(oldMandateId, 0x02, false, newPkEnc, newSalt, dualSig);
    }

    function _toCompact(IPAER.ActionIntent memory a)
        internal
        pure
        returns (ERC7710ReceiptEnforcer.CompactIntent memory)
    {
        return ERC7710ReceiptEnforcer.CompactIntent({
            mandateId: a.mandateId,
            seq: a.seq,
            prevReceiptHead: a.prevReceiptHead,
            intentHash: a.intentHash,
            maxRawOutflow: a.maxRawOutflow,
            minRawReturn: a.minRawReturn,
            daMode: a.daMode,
            daCommitment: a.daCommitment
        });
    }

    function _registerR1WithCounterparty(
        uint256 privKey,
        uint8 scaleExp,
        uint16 cfgFlags,
        address principal,
        address counterparty,
        bytes32 polRoot,
        uint256 leafMask,
        IPAER.MandateGuard memory guard,
        bytes32 salt
    ) internal returns (bytes32) {
        return paer.registerMandate(
            0x02,
            scaleExp,
            cfgFlags,
            _encodeP256PubKey(privKey),
            principal,
            address(vault),
            counterparty,
            polRoot,
            leafMask,
            guard,
            salt
        );
    }

    function _encode7710Args(
        IPAER.ActionIntent memory a,
        IPAER.PolicyLeaf memory leaf,
        bytes32[] memory proof,
        uint256 privKey
    ) internal view returns (bytes memory) {
        bytes memory sig = _signP256(privKey, _intentDigest(a), false);
        return abi.encode(_toCompact(a), leaf, proof, sig);
    }

    function _expect7710Revert(
        bytes memory terms,
        bytes memory args,
        bytes memory execCalldata,
        bytes32 delHash,
        bytes memory expectedErr
    ) internal {
        vm.expectRevert(expectedErr);
        delMgr.redeemSingle(enforcer7710, terms, args, bytes32(0), execCalldata, delHash, address(vault));
    }

    function _mkIntent(
        bytes32 mandateId,
        uint64 seq,
        bytes32 prevHead,
        address target,
        uint256 callVal,
        bytes memory callData,
        uint256 maxOut,
        uint256 minRet
    ) internal pure returns (IPAER.ActionIntent memory) {
        return IPAER.ActionIntent({
            mandateId: mandateId,
            seq: seq,
            prevReceiptHead: prevHead,
            intentHash: keccak256(abi.encodePacked("intent", mandateId, seq)),
            target: target,
            callValue: callVal,
            calldataHash: keccak256(callData),
            maxRawOutflow: maxOut,
            minRawReturn: minRet,
            daMode: 0x00,
            daCommitment: bytes32(0)
        });
    }

    function _buildReceipt(
        bytes32 mandateId,
        uint64 seq,
        bytes32 prevHead,
        bytes32 intentHash,
        bytes32 deltaHash,
        uint64 qSpend,
        uint8 status,
        uint8 daMode,
        bytes32 daCommitment
    ) internal pure returns (IPAER.ExecutionReceipt memory r) {
        bytes32 head = keccak256(abi.encodePacked(bytes32(bytes12(prevHead)), seq, intentHash, deltaHash, qSpend, status));
        r = IPAER.ExecutionReceipt({
            mandateId: mandateId,
            seq: seq,
            receiptHead: head,
            intentHash: intentHash,
            deltaHash: deltaHash,
            quantizedSpend: qSpend,
            outcomeStatus: status,
            daMode: daMode,
            daCommitment: daCommitment
        });
    }

    function _intentHeadAfter(
        IPAER.ActionIntent memory intent,
        IPAER.PolicyLeaf memory leaf,
        bytes4 sel,
        uint256 effOut,
        uint256 retIn,
        uint64 qSpend
    ) internal view returns (bytes32) {
        bytes32 dHash = keccak256(abi.encodePacked(leaf.target, sel, leaf.spendAsset, effOut, retIn, uint8(0x01)));
        bytes32 sh = keccak256(
            abi.encode(
                paer.ACTION_INTENT_TYPEHASH(),
                intent.mandateId,
                intent.seq,
                intent.prevReceiptHead,
                intent.intentHash,
                intent.target,
                intent.callValue,
                intent.calldataHash,
                intent.maxRawOutflow,
                intent.minRawReturn,
                intent.daMode,
                intent.daCommitment
            )
        );
        return keccak256(abi.encodePacked(bytes32(bytes12(intent.prevReceiptHead)), intent.seq, sh, dHash, qSpend, uint8(0x01)));
    }

    function _rawGenesisHead(bytes32 mandateId) internal view returns (bytes32) {
        return keccak256(abi.encodePacked("PAER_V1", block.chainid, address(paer), mandateId));
    }

    function _genesisHead(bytes32 mandateId) internal view returns (bytes32) {
        return bytes32(bytes12(_rawGenesisHead(mandateId)));
    }

    function _intentDigest(IPAER.ActionIntent memory a) internal view returns (bytes32) {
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

    function _receiptDigest(IPAER.ExecutionReceipt memory r) internal view returns (bytes32) {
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

    function _signAttenuation(
        uint256 parentPk,
        uint64 parentSeq,
        IPAER.AttenuateParams memory p
    ) internal view returns (bytes memory) {
        uint256 packedChildG = (uint256(p.childGuard.maxPerAction) << 192)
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
                packedChildG,
                p.salt
            )
        );
        bytes32 dig = keccak256(abi.encodePacked(hex"1901", paer.domainSeparator(), sh));
        return _signP256(parentPk, dig, false);
    }

    function _rotationDigest(
        bytes32 oldMandateId,
        uint64 rotSeq,
        uint8 newAlg,
        bool newRehashSha256,
        bytes32 newPkHash,
        bytes32 newSalt
    ) internal view returns (bytes32) {
        bytes32 sh = keccak256(
            abi.encode(
                paer.KEY_ROTATION_TYPEHASH(),
                oldMandateId,
                rotSeq,
                newAlg,
                newRehashSha256,
                newPkHash,
                newSalt
            )
        );
        return keccak256(abi.encodePacked(hex"1901", paer.domainSeparator(), sh));
    }

    function _revocationDigest(bytes32 mandateId, uint8 reasonCode, uint64 finalSeq)
        internal
        view
        returns (bytes32)
    {
        bytes32 sh = keccak256(
            abi.encode(paer.MANDATE_REVOCATION_TYPEHASH(), mandateId, reasonCode, finalSeq)
        );
        return keccak256(abi.encodePacked(hex"1901", paer.domainSeparator(), sh));
    }

    function _encodeP256PubKey(uint256 privKey) internal pure returns (bytes memory) {
        (uint256 qx, uint256 qy) = vm.publicKeyP256(privKey);
        return abi.encodePacked(qx, qy);
    }

    function _signP256(uint256 privKey, bytes32 digest, bool rehashSha256)
        internal
        pure
        returns (bytes memory)
    {
        bytes32 m = rehashSha256 ? sha256(abi.encodePacked(digest)) : digest;
        (bytes32 r, bytes32 s) = vm.signP256(privKey, m);
        uint256 sU = uint256(s);
        if (sU > R1_HALF_N) {
            s = bytes32(R1_N - sU);
        }
        return abi.encodePacked(r, s);
    }

    function _signK1(uint256 privKey, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privKey, digest);
        uint256 sU = uint256(s);
        if (sU > K1_HALF_N) {
            s = bytes32(K1_N - sU);
            v = (v == 27) ? 28 : 27;
        }
        return abi.encodePacked(r, s, v);
    }

    function _sortedThreeSigners() internal pure returns (address a, address b, address c) {
        a = vm.addr(PK_1271_A);
        b = vm.addr(PK_1271_B);
        c = vm.addr(PK_1271_C);
    }

    function _sign1271TwoOfThree(bytes32 digest) internal pure returns (bytes memory) {
        address a1 = vm.addr(PK_1271_A);
        address a2 = vm.addr(PK_1271_B);
        if (a1 < a2) {
            return abi.encodePacked(_signK1(PK_1271_A, digest), _signK1(PK_1271_B, digest));
        }
        return abi.encodePacked(_signK1(PK_1271_B, digest), _signK1(PK_1271_A, digest));
    }
}
