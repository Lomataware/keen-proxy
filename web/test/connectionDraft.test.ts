import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  manualConnection,
  importConnections,
  classifyConnectionImport,
  canFallback,
  connectionChain,
  copyConnection,
  editedConnection,
  removeConnection,
} from '../src/connectionDraft.ts'
import { boundRouterInterface, editRouterInterface, routerInterfaceID, routerInterfaceName } from '../src/routerInterface.ts'
import type { Connection } from '../src/types.ts'
import { wireGuardToConf } from '../src/wgconf.ts'
const base = {
  protocol: 'vless',
  name: 'Example',
  id: 'example',
  server: 'vpn.example.test',
  port: '443',
  uuid: '00000000-0000-4000-8000-000000000000',
  security: 'reality',
  sni: 'cover.example.test',
  publicKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  shortId: 'ab12',
  flow: 'xtls-rprx-vision',
  fingerprint: 'chrome',
}
test('manual REALITY produces editable sing-box outbound and rejects invalid port', () => {
  const c = manualConnection(base)
  assert.equal(c.outbound?.type, 'vless')
  assert.equal((c.outbound?.tls as any).reality.public_key, base.publicKey)
  assert.throws(() => manualConnection({ ...base, port: '443x' }))
  assert.throws(() => manualConnection({ ...base, uuid: 'invalid' }))
})
test('manual protocols have specific fields and no accidental credentials', () => {
  for (const protocol of ['shadowsocks', 'trojan', 'hysteria2', 'socks']) {
    const c = manualConnection({
      ...base,
      protocol,
      password: 'example-password',
      cipher: 'aes-128-gcm',
      version: '5',
    })
    assert.equal(c.outbound?.type, protocol)
    assert.equal(c.outbound?.uuid, undefined)
  }
  const c = manualConnection({
    ...base,
    protocol: 'wireguard',
    privateKey: 'a',
    peerKey: 'b',
    address: '10.1.0.2/32',
    endpoint: 'vpn.example.test:51820',
  })
  assert.equal(c.wireguard?.peer.endpoint, 'vpn.example.test:51820')
})

test('router interface outbound persists the kernel device, not its label or state', () => {
  const device = { name: 'nwg0', label: '\u042A\u044C', up: false }
  const name = routerInterfaceName(device)
  const fields = { protocol: 'router-interface', id: routerInterfaceID(name, device.name, []), name, routerDevice: device.name }
  const profile = manualConnection(fields)
  assert.deepEqual(JSON.parse(JSON.stringify(profile)), {
    type: 'singbox',
    id: 'nwg0',
    name: device.label,
    outbound: { type: 'direct', bind_interface: 'nwg0' },
  })
  assert.equal(boundRouterInterface(profile), 'nwg0')
  assert.equal(routerInterfaceID(name, device.name, [profile]), 'nwg0-2')
  assert.equal(routerInterfaceID('Direct', device.name, []), 'direct-2')
  assert.throws(() => manualConnection({ ...fields, routerDevice: '' }), /routerDevice/)
})

test('router interface IDs stay outside the failover selector namespace', () => {
  const home: Connection = { id: 'home', name: 'Home', type: 'link', fallback: 'direct' }
  const id = routerInterfaceID('Failover Home', 'nwg0', [home])
  assert.equal(id, 'router-failover-home')
  assert.equal(routerInterfaceID('Failover Home', 'nwg0', [home, { ...home, id }]), `${id}-2`)
  assert.equal(routerInterfaceID('Failover', 'nwg0', [
    { ...home, id: 'failover' }, { ...home, id: '2' },
  ]), 'router-failover')
})

test('router interface names fall back to the kernel name without a firmware label', () => {
  const device = { name: 'wg0', up: true }
  assert.equal(routerInterfaceName(device), 'wg0')
  assert.equal(routerInterfaceName({ ...device, label: '  ' }), 'wg0')
  assert.equal(routerInterfaceName({ ...device, label: ' Home VPN ' }), 'Home VPN')
})

test('only exact bind-interface direct profiles use the simple editor', () => {
  const direct = { type: 'direct', bind_interface: 'wg0' }
  const profile: Connection = { id: 'raw', name: 'Raw', type: 'singbox', outbound: direct }
  assert.equal(boundRouterInterface(profile), 'wg0')
  assert.equal(boundRouterInterface({ ...profile, outbound: { ...direct, routing_mark: 7 } }), undefined)
  assert.equal(boundRouterInterface({ ...profile, outbound: { type: 'direct' } }), undefined)
  assert.equal(boundRouterInterface({ ...profile, outbound: { ...direct, type: 'socks' } }), undefined)
  assert.equal(boundRouterInterface({ ...profile, outbound: undefined, endpoint: direct }), undefined)
})

test('editing a router-interface connection keeps legacy routing references intact', () => {
  const profile: Connection = {
    id: ' WG.EU ', name: 'Office', type: 'singbox', fallback: 'backup', disabled: true,
    outbound: { type: 'direct', bind_interface: 'nwg0' },
  }
  const edited = editRouterInterface(profile, 'Office VPN', 'wg0')
  assert.deepEqual(edited, { ...profile, name: 'Office VPN', outbound: { type: 'direct', bind_interface: 'wg0' } })
  assert.equal(profile.outbound?.bind_interface, 'nwg0')
})

test('file import selects outbounds without importing global routing', () => {
  const profiles = importConnections(
    JSON.stringify({
      outbounds: [
        {
          type: 'vless',
          tag: 'one',
          server: 'vpn.example.test',
          uuid: 'example',
        },
        { type: 'trojan', tag: 'two', password: 'example' },
      ],
      route: { final: 'two' },
      inbounds: [{}],
    }),
    'config.json',
  )
  assert.equal(profiles.length, 2)
  assert.equal(profiles[0]!.name, 'one')
  assert.equal(profiles[0]!.outbound?.tag, undefined)
  assert.equal((profiles[0] as any).route, undefined)
  assert.throws(() =>
    importConnections('{"outbounds":[{"type":"direct"}]}', 'x.json'),
  )
  assert.throws(() =>
    importConnections('x'.repeat(2 * 1024 * 1024 + 1), 'x.txt'),
  )
  assert.throws(() => importConnections('[]', 'x.json'))
})

test('imports a standalone router interface outbound and uses its tag as the display name', () => {
  const { outbound } = manualConnection({
    protocol: 'router-interface', id: 'office', name: 'Office VPN', routerDevice: 'nwg0',
  })
  const tagged = { ...outbound, tag: 'Office VPN' }
  for (const input of [tagged, { outbound: tagged }]) {
    assert.deepEqual(importConnections(JSON.stringify(input), 'profile.json'), [
      { id: '', name: 'Office VPN', type: 'singbox', outbound },
    ])
  }
})

test('mixed JSON imports keep canonical router interface outbounds but not other direct profiles', () => {
  const direct = { type: 'direct', bind_interface: 'wg0' }
  const profiles = importConnections(JSON.stringify({
    outbounds: [
      { type: 'direct', tag: 'plain' },
      { ...direct, tag: 'marked', routing_mark: 7 },
      { ...direct, tag: 'blank', bind_interface: ' ' },
      { ...direct, tag: 'Home VPN' },
      { type: 'socks', tag: 'Proxy', server: 'proxy.example.test' },
    ],
    endpoints: [
      { ...direct, tag: 'not an endpoint' },
      { type: 'wireguard', tag: 'WireGuard' },
    ],
  }), 'config.json')
  assert.deepEqual(profiles, [
    { id: '', name: 'Home VPN', type: 'singbox', outbound: direct },
    { id: '', name: 'Proxy', type: 'singbox', outbound: { type: 'socks', server: 'proxy.example.test' } },
    { id: '', name: 'WireGuard', type: 'singbox', endpoint: { type: 'wireguard' } },
  ])
})

test('WireGuard import rejects commands, unknown options and multiple peers', () => {
  const conf =
    '[Interface]\nPrivateKey=a\nAddress=10.1.0.2/32\n[Peer]\nPublicKey=b\nEndpoint=vpn.example.test:51820'
  assert.equal(
    importConnections(conf, 'x.conf')[0]!.wireguard?.address[0],
    '10.1.0.2/32',
  )
  assert.throws(() => importConnections(conf + '\nPostUp=echo bad', 'x.conf'))
  assert.throws(() =>
    importConnections(conf + '\n[Peer]\nPublicKey=c', 'x.conf'),
  )
})

test('ordinary WireGuard accepts DNS metadata and omits it from the tunnel', () => {
  const plain =
    '[Interface]\nPrivateKey=a\nAddress=10.1.0.2/32\nDNS=1.1.1.1,8.8.8.8\n[Peer]\nPublicKey=b\nEndpoint=vpn.example.test:51820'
  const plainWG = importConnections(plain, 'profile.conf')[0]!
  assert.equal(plainWG.type, 'wireguard')
  assert.equal(plainWG.amneziawg, undefined)
  assert.deepEqual(Object.keys(plainWG).sort(), ['id', 'name', 'type', 'wireguard'])
  assert.deepEqual(plainWG.wireguard, {
    private_key: 'a',
    address: ['10.1.0.2/32'],
    peer: { endpoint: 'vpn.example.test:51820', public_key: 'b' },
  })
  const plainRaw = JSON.stringify(plainWG)
  assert.equal(plainRaw.includes('1.1.1.1'), false)
  assert.equal(plainRaw.includes('8.8.8.8'), false)

  const repeated = importConnections(
    '[Interface]\nPrivateKey=a\nAddress=10.1.0.2/32\nDNS=1.1.1.1\nDNS=9.9.9.9\n[Peer]\nPublicKey=b\nEndpoint=vpn.example.test:51820',
    'profile.conf',
  )[0]!
  assert.equal(repeated.wireguard?.peer.endpoint, 'vpn.example.test:51820')
  assert.equal(JSON.stringify(repeated).includes('9.9.9.9'), false)

  const mixed =
    '[Interface]\nPrivateKey=a\nAddress=10.1.0.2/32\nDNS = 1.1.1.1, 2001:DB8::53, ::ffff:192.0.2.1, resolver.example., corp.lan\nMTU=1280\n[Peer]\nPublicKey=b\nPresharedKey=c\nEndpoint=vpn.example.test:51820\nAllowedIPs=0.0.0.0/0, ::/0\nPersistentKeepalive=25'
  const connection = importConnections(mixed, 'profile.conf')[0]!
  assert.deepEqual(connection.wireguard, {
    private_key: 'a',
    address: ['10.1.0.2/32'],
    mtu: 1280,
    peer: {
      endpoint: 'vpn.example.test:51820',
      public_key: 'b',
      preshared_key: 'c',
      allowed_ips: ['0.0.0.0/0', '::/0'],
      keepalive: 25,
    },
  })
  const raw = JSON.stringify(connection)
  for (const token of ['1.1.1.1', '2001:DB8::53', '192.0.2.1', 'resolver.example', 'corp.lan'])
    assert.equal(raw.includes(token), false, token)
})

test('WireGuard .conf import defaults bare host prefixes and does not pin the client port', () => {
  const iface = '[Interface]\nPrivateKey=a\nAddress=10.1.0.2, 2001:db8::2, 10.2.0.3/24, 2001:db8:1::2/64\n'
  const peer = '\n[Peer]\nPublicKey=b\nPresharedKey=c\nEndpoint=vpn.example.test:51820\nAllowedIPs=0.0.0.0/0'
  for (const port of ['0', '51821', '65535']) {
    const [profile] = importConnections(iface + 'ListenPort=' + port + '\nDNS=1.1.1.1' + peer, 'profile.conf')
    assert.deepEqual(profile?.wireguard, {
      private_key: 'a',
      address: ['10.1.0.2/32', '2001:db8::2/128', '10.2.0.3/24', '2001:db8:1::2/64'],
      peer: { endpoint: 'vpn.example.test:51820', public_key: 'b', preshared_key: 'c', allowed_ips: ['0.0.0.0/0'] },
    })
  }
  for (const port of ['', '-1', '1.5', '65536']) {
    assert.throws(() => importConnections(iface + 'ListenPort=' + port + peer, 'profile.conf'), {
      message: 'Invalid WireGuard ListenPort',
    })
  }
  assert.throws(() => importConnections(iface + peer + '\nListenPort=51821', 'profile.conf'), {
    message: 'Unsupported WireGuard setting: listenport',
  })
})

test('the file wizard recognizes a Windows WireGuard export with a bare address and ListenPort', () => {
  const file = [
    '\uFEFF[Interface]', 'PrivateKey=a', 'Address=192.0.2.10', 'ListenPort=51821',
    '[Peer]', 'PublicKey=b', 'Endpoint=vpn.example.test:51820',
  ].join('\r\n')
  const result = classifyConnectionImport(file, 'client.CONF', 'wireguard')
  assert.equal(result.kind, 'profiles')
  assert.equal(result.profiles.length, 1)
  const [profile] = result.profiles
  assert.equal(profile?.type, 'wireguard')
  assert.deepEqual(profile?.wireguard?.address, ['192.0.2.10/32'])
  assert.equal(profile?.wireguard?.peer.endpoint, 'vpn.example.test:51820')
})

test('ordinary WireGuard rejects invalid DNS metadata, hooks and extra peers', () => {
  const iface = '[Interface]\nPrivateKey=a\nAddress=10.1.0.2/32\n'
  const peer = '[Peer]\nPublicKey=b\nEndpoint=vpn.example.test:51820'
  for (const dns of [
    'https://resolver.example',
    '999.1.1.1',
    'fe80::1%eth0',
    '1.1.1.1,',
    '1.1.1.1,,8.8.8.8',
    '',
    '192.168.001.1',
    '[2001:db8::1]',
    '2001:\tdb8::53',
    '::ffff:192.168.001.1',
    '2001:db8:::53',
    'b\u00fccher.example',
    '-bad.example',
    'bad-.example',
    'bad..example',
    'a'.repeat(64) + '.example',
  ])
    assert.throws(() => importConnections(iface + 'DNS = ' + dns + '\n' + peer, 'profile.conf'), {
      message: 'invalid DNS metadata',
    })
  assert.throws(
    () => importConnections(iface + 'DNS=1.1.1.1\nDNS=https://bad.example\n' + peer, 'profile.conf'),
    { message: 'invalid DNS metadata' },
  )
  assert.throws(
    () => importConnections(iface + 'DNS=1.1.1.1\nPostUp=echo bad\n' + peer, 'profile.conf'),
    { message: 'Unsupported WireGuard setting: postup' },
  )
  assert.throws(
    () => importConnections(iface + 'DNS=1.1.1.1\nPreUp=echo bad\n' + peer, 'profile.conf'),
    { message: 'Unsupported WireGuard setting: preup' },
  )
  assert.throws(
    () => importConnections(iface + 'DNS=1.1.1.1\nTable=off\n' + peer, 'profile.conf'),
    { message: 'Unsupported WireGuard setting: table' },
  )
  assert.throws(
    () => importConnections(iface + 'DNS=1.1.1.1\n' + peer + '\n[Peer]\nPublicKey=c', 'profile.conf'),
    { message: 'Unsupported WireGuard section' },
  )
  assert.throws(() => importConnections(iface + peer + '\nDNS=1.1.1.1', 'profile.conf'), {
    message: 'Unsupported WireGuard setting: dns',
  })
})

const awgProfile = '\uFEFF# keep this profile intact\r\n[Interface]\r\nPrivateKey = private-secret\r\nAddress = 10.1.0.2/32\r\nDNS = 1.1.1.1\r\nJc = 4\r\nJmin = 40\r\nJmax = 70\r\nS1 = 0\r\nS2 = 0\r\nS3 = 12\r\nS4 = 16\r\nH1 = 100-200\r\nH2 = 201-300\r\nH3 = 301-400\r\nH4 = 401-500\r\nI1 = <b 0xc0ffee><r 32><t><c>\r\n[Peer]\r\nPublicKey = peer-key\r\nPresharedKey = psk-secret\r\nEndpoint = vpn.example.test:51820\r\nAllowedIPs = 0.0.0.0/0, ::/0\r\n'

test('AWG imports preserve the complete profile including ranges and CPS data', () => {
  for (const filename of ['profile.conf', 'profile.CONF', 'profile.txt']) {
    const connection = importConnections(awgProfile, filename)[0]!
    assert.equal(connection.type, 'amneziawg')
    assert.equal(connection.amneziawg, awgProfile)
    assert.equal(connection.wireguard, undefined)
  }
  for (const key of ['Jc', 'Jmin', 'Jmax', 'S1', 'S2', 'S3', 'S4', 'H1', 'H2', 'H3', 'H4', 'I1', 'I2', 'I3', 'I4', 'I5', 'HeaderProtectionKey', 'ContentPaddingAddition', 'RandomTrailers', 'DisableCookies', 'RekeyAfterTime', 'RekeyTimeout', 'RejectAfterTime', 'KeepaliveTimeout', 'MaxHandshakeAttempts']) {
    const profile = `[Interface]\nPrivateKey=a\nAddress=10.1.0.2/32\n${key.toLowerCase()}=1\n[Peer]\nPublicKey=b\nEndpoint=vpn.example.test:51820`
    assert.equal(importConnections(profile, 'x.conf')[0]!.amneziawg, profile)
  }
})

test('editing a serialized AWG draft retains the complete raw profile', () => {
  const imported = importConnections(awgProfile, 'profile.conf')[0]!
  const restored = JSON.parse(JSON.stringify({ ...imported, id: 'awg', name: 'AWG' })) as Connection
  const local = copyConnection(restored)
  const editedText = local.amneziawg!.replace('H1 = 100-200', 'H1 = 500-600')
  const edited = manualConnection({
    protocol: 'amneziawg',
    id: local.id,
    name: 'Edited AWG',
    amneziawg: editedText,
  })
  assert.equal(edited.type, 'amneziawg')
  assert.equal(JSON.parse(JSON.stringify(edited)).amneziawg, editedText)
  assert.equal(restored.amneziawg, awgProfile)
  assert.equal(edited.wireguard, undefined)
})

test('ordinary WireGuard imports remain structured WireGuard profiles', () => {
  const profile = '[Interface]\nPrivateKey=a\nAddress=10.1.0.2/32\n[Peer]\nPublicKey=b\nEndpoint=vpn.example.test:51820'
  const connection = importConnections(profile, 'profile.conf')[0]!
  assert.equal(connection.type, 'wireguard')
  assert.equal(connection.amneziawg, undefined)
  assert.equal(connection.wireguard?.peer.endpoint, 'vpn.example.test:51820')
  assert.throws(() => manualConnection({ protocol: 'amneziawg', id: 'awg', name: 'AWG', amneziawg: ' ' }))
})
test('fallback rejects cycles and returns inherited chain without mutations', () => {
  const list: Connection[] = [
    { id: 'a', name: 'A', type: 'link', fallback: 'b' },
    { id: 'b', name: 'B', type: 'link', fallback: 'c' },
    { id: 'c', name: 'C', type: 'link' },
  ]
  assert.equal(canFallback(list, 'c', 'a'), false)
  assert.equal(canFallback(list, 'a', 'a'), false)
  assert.equal(canFallback(list, 'a', 'missing'), false)
  assert.equal(canFallback(list, 'c', 'direct'), true)
  assert.deepEqual(connectionChain(list, 'a'), ['a', 'b', 'c'])
  assert.equal(list[0]!.fallback, 'b')
})
test('import preserves source tag as display name but removes reserved tag from profile', () => {
  const c = importConnections(
    '{"type":"trojan","tag":"My server","server":"vpn.example.test","server_port":443,"password":"example"}',
    'x.json',
  )[0]!
  assert.equal(c.name, 'My server')
  assert.equal(c.outbound?.tag, undefined)
})
test('imported reactive profiles can be copied for validation and saving', async () => {
  const { reactive } = await import('vue')
  const { copyConnection } = await import('../src/connectionDraft.ts')
  const profile = reactive(
    importConnections(
      '{"type":"trojan","server":"vpn.example.test","server_port":443,"password":"example"}',
      'profile.json',
    )[0]!,
  )
  const copy = copyConnection(profile)
  assert.equal(copy.outbound?.password, 'example')
  copy.name = 'Changed'
  assert.notEqual(profile.name, copy.name)
})

test('manual TLS and unencrypted VLESS preserve explicit security choices', () => {
  const plain = manualConnection({ ...base, security: 'none', flow: '' })
  assert.equal(plain.outbound?.tls, undefined)
  assert.equal(plain.outbound?.flow, undefined)
  const tls = manualConnection({
    ...base,
    security: 'tls',
    sni: '',
    fingerprint: '',
  })
  assert.equal(
    (tls.outbound?.tls as { server_name: string }).server_name,
    base.server,
  )
  assert.equal((tls.outbound?.tls as { reality?: unknown }).reality, undefined)
  assert.throws(() => manualConnection({ ...base, publicKey: '' }), /publicKey/)
  assert.throws(
    () => manualConnection({ ...base, publicKey: 'bad' }),
    /publicKey/,
  )
  assert.throws(() => manualConnection({ ...base, shortId: 'abc' }), /shortId/)
  assert.throws(() => manualConnection({ ...base, port: '65536' }), /port/)
  assert.throws(
    () => manualConnection({ ...base, protocol: 'unknown' }),
    /protocol/,
  )
})
test('WireGuard optional values and SOCKS credentials survive manual entry', () => {
  const wg = manualConnection({
    ...base,
    protocol: 'wireguard',
    privateKey: 'a',
    peerKey: 'b',
    address: '10.1.0.2/32, 2001:db8::1/128',
    endpoint: 'vpn.example.test:51820',
    psk: 'c',
    mtu: '1400',
    keepalive: '25',
  }).wireguard!
  assert.equal(wg.mtu, 1400)
  assert.equal(wg.peer.keepalive, 25)
  assert.equal(wg.peer.preshared_key, 'c')
  assert.equal(wg.address.length, 2)
  const socks = manualConnection({
    ...base,
    protocol: 'socks',
    username: 'test',
    password: ' example ',
    version: '',
  }).outbound!
  assert.equal(socks.password, ' example ')
  assert.equal(socks.version, '5')
})
test('manual WireGuard entry defaults bare host prefixes and keeps explicit ones', () => {
  const fields = {
    ...base,
    protocol: 'wireguard',
    privateKey: 'a',
    peerKey: 'b',
    endpoint: 'vpn.example.test:51820',
  }
  const wg = manualConnection({
    ...fields,
    address: '10.1.0.2, 2001:db8::2, 10.2.0.3/24, 2001:db8:1::2/64',
  }).wireguard!
  assert.deepEqual(wg.address, ['10.1.0.2/32', '2001:db8::2/128', '10.2.0.3/24', '2001:db8:1::2/64'])
  assert.equal(wg.peer.endpoint, 'vpn.example.test:51820')
  assert.throws(() => manualConnection({ ...fields, address: '  ' }), /address/)
})
test('imports links and endpoint wrappers while rejecting malformed containers', () => {
  assert.equal(importConnections('vless://example', 'x.txt')[0]!.type, 'link')
  assert.deepEqual(
    importConnections('tt://?example', 'x.txt')[0],
    { id: '', name: '', type: 'link', link: 'tt://?example' },
  )
  assert.equal(
    importConnections(
      '{"endpoint":{"type":"wireguard","tag":"one"}}',
      'x.json',
    )[0]!.endpoint?.type,
    'wireguard',
  )
  assert.equal(
    importConnections('{"type":"wireguard"}', 'x.json')[0]!.endpoint?.type,
    'wireguard',
  )
  for (const text of [
    '',
    '{"outbounds":{}}',
    '{"outbound":{}}',
    '{"endpoints":{}}',
    '{"type":2}',
    '{',
  ])
    assert.throws(() => importConnections(text, 'x.json'))
})
test('WireGuard file parsing preserves supported optional fields and rejects invalid input', () => {
  const file =
    '\uFEFF# test\n[Interface]\nPrivateKey=a\nAddress=10.1.0.2/32\nMTU=1400\n\n[Peer]\nPublicKey=b\nPresharedKey=c\nEndpoint=vpn.example.test:51820\nAllowedIPs=0.0.0.0/0, ::/0\nPersistentKeepalive=25'
  const wg = importConnections(file, 'x.CONF')[0]!.wireguard!
  assert.equal(wg.mtu, 1400)
  assert.equal(wg.peer.keepalive, 25)
  assert.equal(wg.peer.allowed_ips?.length, 2)
  assert.equal(wg.peer.preshared_key, 'c')
  for (const bad of [
    file.replace('MTU=1400', 'MTU=invalid'),
    file.replace('PersistentKeepalive=25', 'PersistentKeepalive=invalid'),
    file.replace('[Peer]', '[Unknown]'),
    '[Interface]\nInvalid line',
    '[Interface]\nAddress=10.1.0.2/32',
  ])
    assert.throws(() => importConnections(bad, 'x.conf'))
})

test('WireGuard import accumulates repeated addresses and allowed IPs in export order', () => {
  const file = `
[Interface]
PrivateKey = a
Address = 10.1.0.2/32, fd00::2/128
Address = 10.2.0.2/32
[Peer]
PublicKey = b
Endpoint = vpn.example.test:51820
AllowedIPs = 192.0.2.0/24
AllowedIPs = 2001:db8::/32, 198.51.100.0/24
`
  const wg = importConnections(file, 'profile.conf')[0]!.wireguard!
  assert.deepEqual(wg.address, ['10.1.0.2/32', 'fd00::2/128', '10.2.0.2/32'])
  assert.deepEqual(wg.peer.allowed_ips, ['192.0.2.0/24', '2001:db8::/32', '198.51.100.0/24'])
  assert.deepEqual(importConnections(wireGuardToConf(wg), 'export.conf')[0]!.wireguard, wg)
})
test('port bounds, TLS activation and REALITY options are preserved exactly', () => {
  for (const port of ['1', '65535'])
    assert.equal(
      manualConnection({ ...base, port }).outbound?.server_port,
      Number(port),
    )
  assert.throws(() => manualConnection({ ...base, port: '0' }), /port/)
  const c = manualConnection({ ...base, fingerprint: 'firefox' }).outbound!
    .tls as {
    enabled: boolean
    utls: { enabled: boolean; fingerprint: string }
    reality: { enabled: boolean; short_id: string }
  }
  assert.equal(c.enabled, true)
  assert.equal(c.utls.enabled, true)
  assert.equal(c.utls.fingerprint, 'firefox')
  assert.equal(c.reality.enabled, true)
  assert.equal(c.reality.short_id, 'ab12')
  const empty = manualConnection({ ...base, shortId: '' }).outbound!.tls as {
    reality: { short_id: string }
  }
  assert.equal(empty.reality.short_id, '')
  const { sni, ...withoutSni } = base
  assert.equal(
    (
      manualConnection({ ...withoutSni, security: 'tls' }).outbound!.tls as {
        server_name: string
      }
    ).server_name,
    base.server,
  )
})
test('WireGuard rejects each missing required field independently', () => {
  const lines = [
    '[Interface]',
    'PrivateKey=a',
    'Address=10.1.0.2/32',
    '[Peer]',
    'PublicKey=b',
    'Endpoint=vpn.example.test:51820',
  ]
  for (const index of [1, 2, 4, 5])
    assert.throws(() =>
      importConnections(
        lines.filter((_, i) => i !== index).join('\n'),
        'x.conf',
      ),
    )
})
test('file size boundary and valid fallback termination remain usable', () => {
  const link = 'vless://example'
  assert.equal(
    importConnections(link + ' '.repeat(2 * 1024 * 1024 - link.length), 'x.txt')
      .length,
    1,
  )
  const list: Connection[] = [
    { id: 'a', name: 'A', type: 'link' },
    { id: 'b', name: 'B', type: 'link' },
  ]
  assert.equal(canFallback(list, 'a', ''), true)
  assert.equal(canFallback(list, 'a', 'b'), true)
  assert.deepEqual(connectionChain(list, 'missing'), ['missing'])
})
test('fallback follows the selected profile rather than a different list entry', () => {
  const list: Connection[] = [
    { id: 'a', name: 'A', type: 'link' },
    { id: 'b', name: 'B', type: 'link', fallback: 'c' },
    { id: 'c', name: 'C', type: 'link', fallback: 'b' },
  ]
  assert.equal(canFallback(list, 'a', 'b'), false)
})
test('deleting a standalone profile mutates the canonical draft, not a filtered display copy', () => {
  const canonical: Connection[] = [
    { id: 'plain', name: 'Plain', type: 'link' },
    { id: 'feed-a', name: 'A', type: 'link', subscription: 'feed' },
    { id: 'other', name: 'Other', type: 'link' },
  ]
  // The Connections view displays a filtered copy without subscription members.
  const display = canonical.filter((c) => !c.subscription)
  removeConnection(canonical, display[0]!.id)
  assert.deepEqual(canonical.map((c) => c.id), ['feed-a', 'other'])
  // Unknown IDs leave the draft untouched.
  removeConnection(canonical, 'missing')
  assert.equal(canonical.length, 2)
})

test('reimporting a profile keeps its disabled state and fallback', () => {
  const previous: Connection = {
    id: 'fi',
    name: 'Finland',
    type: 'link',
    link: 'vless://old',
    disabled: true,
    fallback: 'nl',
  }
  const rebuilt: Connection = { id: 'fi', name: 'Finland', type: 'link', link: 'vless://new' }
  const saved = editedConnection(previous, rebuilt)
  assert.equal(saved.disabled, true)
  assert.equal(saved.fallback, 'nl')
  assert.equal(saved.link, 'vless://new')
  assert.equal(editedConnection(null, rebuilt), rebuilt)
})
