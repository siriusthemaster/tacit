#!/usr/bin/env bash
# tools/stealth-vault-factory-deploy.sh: deploys StealthVaultFactory (silent stealth exits, stage 2) through the deterministic CREATE2 deployer, so its
# address depends only on its code and arguments. Sepolia (or a Sepolia fork) only. Prints FACTORY=0x…; if it is already deployed it only prints it.
#   RPC=https://ethereum-sepolia-rpc.publicnode.com KEY=0x… (a throwaway test key, pays gas only) bash tools/stealth-vault-factory-deploy.sh
set -euo pipefail
export PATH=$HOME/.foundry/bin:$PATH
RPC=${RPC:?}
KEY=${KEY:?a throwaway Sepolia test key}
CREATE2=0x4e59b44847b379578588920ca78fbf26c0b4956c
MSF=0x000000000e8CB9ed9DC2114d79d9215eacb9cB07
PQEXEC=0x00000000b6283E903Fb49E8734609676d494c2cE
SLHDSA=0x5Ce3A739757323aF403Be00E0C574b9ecABcCD42
SALT=$(cast keccak "tacit/stealth-vault-factory/v1")
[ "$(cast chain-id --rpc-url $RPC)" = "11155111" ] || { echo "not Sepolia"; exit 1; }
cd "$(dirname "$0")/../contracts"
FOUNDRY_PROFILE=stealth forge build --silent
CODE=$(FOUNDRY_PROFILE=stealth forge inspect src/stealth/StealthVaultFactory.sol:StealthVaultFactory bytecode)
ARGS=$(cast abi-encode "f(address,address,address)" $MSF $PQEXEC $SLHDSA | sed 's/^0x//')
INIT=$CODE$ARGS
FACTORY=$(cast create2 --deployer $CREATE2 --salt $SALT --init-code $INIT | grep -oE '0x[0-9a-fA-F]{40}' | head -1)
if [ "$(cast code $FACTORY --rpc-url $RPC)" = "0x" ]; then
  cast send $CREATE2 "$SALT$(echo $INIT | sed 's/^0x//')" --private-key $KEY --rpc-url $RPC --json | python3 -c "import json,sys;d=json.load(sys.stdin);print('deploy tx',d['transactionHash'],'status',d['status'],'gasUsed',int(d['gasUsed'],16))"
  for i in $(seq 1 30); do [ "$(cast code $FACTORY --rpc-url $RPC)" != "0x" ] && break; sleep 2; done
fi
[ "$(cast code $FACTORY --rpc-url $RPC)" != "0x" ] || { echo "no code at $FACTORY"; exit 1; }
echo "FACTORY=$FACTORY"
