#!/usr/bin/env bash
# tools/stealth-vault-sepolia-deploy.sh: deploys a src multisig vault whose ONLY owner is PQExecutor, configured with a fresh SLH-DSA-SHA2-128s TEST key. Sepolia (or a Sepolia fork) only.
set -euo pipefail
export PATH=$HOME/.foundry/bin:$PATH
RPC=${RPC:?}
KEY=${KEY:?a throwaway Sepolia test key}
FACTORY=0x000000000e8CB9ed9DC2114d79d9215eacb9cB07
PQEXEC=0x00000000b6283E903Fb49E8734609676d494c2cE
SLHDSA=0x5Ce3A739757323aF403Be00E0C574b9ecABcCD42
PK=${PQ_PUBKEY:?32-byte SLH-DSA-SHA2-128s public key, 0x-hex}
[ "$(cast chain-id --rpc-url $RPC)" = "11155111" ] || { echo "not Sepolia"; exit 1; }
SALT=$(python3 -c "import secrets;print(secrets.randbelow(2**95))")
CFG=$(cast calldata "configure((address,bytes)[],uint16,address[],uint16)" "[($SLHDSA,$PK)]" 1 "[]" 0)
ARGS=("[$PQEXEC]" 0 1 $PQEXEC $SALT "[$PQEXEC]" "[0]" "[$CFG]")
SIG="createWithCalls(address[],uint32,uint256,address,uint256,address[],uint256[],bytes[])"
WALLET=$(cast parse-bytes32-address $(cast call $FACTORY "$SIG" "${ARGS[@]}" --from $(cast wallet address --private-key $KEY) --rpc-url $RPC))
echo "predicted vault $WALLET"
cast send $FACTORY "$SIG" "${ARGS[@]}" --private-key $KEY --rpc-url $RPC --json | python3 -c "import json,sys;d=json.load(sys.stdin);print('deploy tx',d['transactionHash'],'status',d['status'],'gasUsed',int(d['gasUsed'],16))"
echo "VAULT=$WALLET"
