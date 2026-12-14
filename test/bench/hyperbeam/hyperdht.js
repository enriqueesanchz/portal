// A private Hyperswarm DHT for hyperbeam: a bootstrap node on HOST:49737
// and N persistent nodes on the next ports, so peers can announce, look each
// other up and learn their NAT type.
const DHT = require('hyperdht')
const host = process.argv[2]
const n = Number(process.argv[3] || 4)

async function main () {
  await DHT.bootstrapper(49737, host).ready()
  const bootstrap = [{ host, port: 49737 }]
  for (let i = 1; i <= n; i++) {
    await new DHT({ bootstrap, host, port: 49737 + i, ephemeral: false, firewalled: false }).ready()
  }
  console.log('hyperdht up')
}

main()
