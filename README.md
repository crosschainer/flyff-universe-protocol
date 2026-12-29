# Flyff Universe — Universal Protocol & Asset Specification

This document consolidates the complete wire protocol, asset container format, cryptographic schemes, anti-cheat mechanisms, and binary entity serialization used by **Flyff Universe**.

| Metadata | Value |
|---|---|
| **Spec Version** | `1.0` |
| **Client Protocol Version** | `0x00101801` (`1054721`) |
| **Client Build Stamps** | `StampA = 0x20be42db`, `StampB = 0xef8c6cff` |
| **Opcode XOR Mask** | `0x643ab800` |
| **Reference Client WASM** | `9,581,144` bytes (SHA-256 `c233a1e95038b7a0`) |

> **Conventions**
> - All multi-byte integers and IEEE-754 floats are **little-endian** unless explicitly marked **(BE)**.
> - `string` = `u32 byteLength` followed by `byteLength` UTF-8 bytes (no null terminator).
> - `blob` = `u32 byteLength` followed by `byteLength` raw bytes.
> - Gameplay opcodes follow the client convention `wireOpcode = rawId ^ 0x643ab800`.

---

## Table of Contents

1. [Network Endpoints & Transport](#1-network-endpoints--transport)
2. [Asset Loading, Packaging & Decryption](#2-asset-loading-packaging--decryption)
3. [WebSocket Frame Encryption & Integrity](#3-websocket-frame-encryption--integrity)
4. [Authentication, Pre-Game & Session Lifecycle](#4-authentication-pre-game--session-lifecycle)
5. [Anti-Cheat Mechanisms](#5-anti-cheat-mechanisms)
6. [Client → Server (C→S) Packet Reference](#6-client--server-cs-packet-reference)
7. [Server → Client (S→C) Packet Reference](#7-server--client-sc-packet-reference)
8. [Binary Blobs (Entities, Inventory, Equipment, Quests, Vendors, Taskbar)](#8-binary-blobs-entities-inventory-equipment-quests-vendors-taskbar)
9. [Deterministic Gameplay & Sync Formulas](#9-deterministic-gameplay--sync-formulas)
10. [Complete WASM Packet Registry Architecture](#10-complete-wasm-packet-registry-architecture)

---

## 1. Network Endpoints & Transport

| Endpoint | URL / Value | Purpose |
|---|---|---|
| Asset CDN | `https://cdn-universe.flyff.com/client/` | Encrypted `.bin` asset packages & `filemap.bin` |
| Lobby WebSocket | `wss://login-lb-universe.flyff.com/` | Login (`0x0101`) and live Server/Channel list (`0x0104`) |
| Game WebSocket | Per-server `wss://...` from `0x0104` | Character select (`0x0102`/`0x0107`), session resume (`0x0103`), gameplay |
| Required `Origin` Header | `https://universe.flyff.com` | Must be sent on every WebSocket upgrade request |

**WebSocket rules**:
- Every message is sent as a single **Binary** WebSocket message (`endOfMessage: true`).
- Disable automatic WebSocket protocol-level ping/pong (`KeepAliveInterval = 0`) and send application-level heartbeats (`0x0100`, see §4.2) every **15 seconds** and in reply to server `0x0100` acks.
- Reassemble fragmented incoming binary frames up to a 4 MiB safety limit.

---

## 2. Asset Loading, Packaging & Decryption

### 2.1 Virtual Filesystem Index (`filemap.bin`)

The CDN hosts `filemap.bin`, a `%CJS` package whose inflated payload maps logical asset paths (e.g. `model/part_male.o3d`, `world/wdmadrigal/wdmadrigal27-12.lnd`) to physical `.bin` archives.

**Binary layout of inflated `filemap.bin`:**

```text
u32  stringTableLen
u8   stringTable[stringTableLen]       // null-terminated Latin-1 strings
u32  fileCount
i32  fileNameOffsets[fileCount]        // byte offsets into stringTable
u32  dirCount
i32  dirNameOffsets[dirCount]          // byte offsets into stringTable
u32  recordCount
Record[recordCount]:
  u16  dirIndex                        // index into dirs[]
  i32  archiveStemOffset               // archive filename stem in stringTable
  u8   hashAndFlag[5]                  // 4-byte hash + 1-byte flag
  i32  entryCount                      // consumes next entryCount items from fileNameOffsets[]
```

- Each record maps `dir + "/" + file` → `dir + "/" + stem + ".bin"`.
- **Texture archive lookup**: `filemap.bin` indexes model textures under `model/texture/etc1`. Desktop clients fetch the same archive stem under `model/texturemid/dxt/<stem>.bin` (DXT1/DXT3/DXT5).
- **Fallback**: If a logical path is absent from `filemap.bin`, replace its file extension with `.bin`.

### 2.2 `.bin` Container Format (`%CJS` / `%MAP`)

Every CDN asset file starts with a **13-byte header**:

| Offset | Size | Type | Description |
|---:|---:|---|---|
| `0` | 4 | ASCII | Magic: `"%CJS"` (general assets/models/data) or `"%MAP"` (map data) |
| `4` | 1 | `u8` | Container version (must be `1`) |
| `5` | 4 | `u32` | `uncompressedSize` (expected inflated byte length) |
| `9` | 4 | `u32` | `compressedSize` (Zlib stream byte length) |
| `13` | `N` | `u8[]` | Either raw Zlib stream or Blowfish-ECB encrypted Zlib stream |

**Unpacking algorithm:**
1. Attempt direct Zlib inflate (`RFC 1950`, `0x78 ...` header) on `file[13 .. 13 + compressedSize]`. If inflation succeeds and `output.Length == uncompressedSize`, the package is **unencrypted**.
2. Otherwise, the payload is **Blowfish-ECB encrypted**:
   - Compute padded length: `padded = (compressedSize & ~7u) + 8`.
   - Copy `file[13..]` into a zero-padded `padded`-byte buffer.
   - Derive the 16-byte Blowfish key from `(magic, uncompressedSize, compressedSize)`.
   - Decrypt in 8-byte ECB blocks, then Zlib-inflate the first `compressedSize` plaintext bytes.
   - Verify `inflated.Length == uncompressedSize`.

### 2.3 Per-File 16-Byte Blowfish Key Derivation

The 16-byte key consists of four **little-endian** `u32` words:

| Word Offset | `%CJS` Key Word (LE `u32`) | `%MAP` Key Word (LE `u32`) |
|---:|---|---|
| `0..3` | `0x696c6b31` (`1768515649`, `"1kli"`) | `0x6a61684a` (`1784766794`, `"Jhaj"`) |
| `4..7` | `compressedSize ^ 0x00000041` (`65`) | `uncompressedSize ^ 0x0000004e` (`78`) |
| `8..11` | `0x616d644d` (`1634558285`, `"Mdma"`) | `0x65726849` (`1702064969`, `"Ihre"`) |
| `12..15` | `uncompressedSize ^ 0xffffff9a` | `compressedSize ^ 0xffffffe0` |

### 2.4 Blowfish-ECB Variant Details

- **Initial P-array (18 × `u32`) & S-boxes (4 × 256 × `u32`)**: Standard Bruce Schneier hexadecimal digits of $\pi$ (`P[0] = 0x243f6a88`, `P[1] = 0x85a308d3`, …).
- **Key schedule XOR**: Each of the 18 P-entries is XORed with `ReadUInt32BigEndian(key[(i % 4) * 4 ..])` (**big-endian** key words), followed by standard 521-iteration zero-block Feistel encryption of `P` and `S`.
- **Block decryption endianness (CRITICAL)**: Each 8-byte ECB block is read and written as two **little-endian** `u32` words `(L, R)`:
  ```text
  L = ReadU32LE(block[0..4])
  R = ReadU32LE(block[4..8])
  DecryptBlock(P, S, ref L, ref R)   // standard 16-round Blowfish Feistel
  WriteU32LE(out[0..4], L)
  WriteU32LE(out[4..8], R)
  ```

### 2.5 `CJS` Binary DOM Format

Inflated `%CJS` payloads (except `filemap.bin`) are binary JSON-like trees called **CJS**.

**32-byte Header:**

| Offset | Field | Constraint |
|---:|---|---|
| `0` | `u32 headerSize` | Must be `32` |
| `4` | `u32 recordCount` | Node count (root is index `0`) |
| `8` | `u32 auxOffset` | `32 + recordCount * 8` |
| `12` | `u32 auxCount` | Object key-value pair count |
| `16` | `u32 arrayOffset` | `auxOffset + auxCount * 8` |
| `20` | `u32 arrayCount` | Number of 8-byte slots in binary byte pool |
| `24` | `u32 blobOffset` | `arrayOffset + arrayCount * 8` |
| `28` | `u32 blobSize` | UTF-8 string table size (`blobOffset + blobSize <= len`) |

**Node Record (`8 bytes` at `32 + index * 8`):**
- `u32 packed`: `kind = packed & 0x0F`, `extra = packed >> 4`
- `u32 value`: payload/index depending on `kind`

| `kind` | Type | Interpretation of `(extra, value)` |
|---:|---|---|
| `0` | `Null` | Null / empty |
| `1` | `Bool` | `value != 0` |
| `2` | `Int` | `(i32)value` |
| `3` | `UInt` | `value` |
| `4` | `Float` | `f32` bits at `36 + index * 8` |
| `5` | `String` | Null-terminated UTF-8 string at `blobOffset + value` |
| `6` | `Array` | `extra` contiguous node records starting at index `value` |
| `7` | `Object` | `extra` contiguous 8-byte aux entries starting at `auxOffset + value * 8`, each `(u32 keyBlobOffset, u32 valueNodeIndex)` |
| `8` | `Bytes` | `extra` raw bytes starting at `arrayOffset + value * 8` |

### 2.6 Decoded Asset Formats Inside CJS

- **Textures**: `format` + `levels[0].{width, height, data}`:
  - `0` = RGBA8, `1` = RGB8, `6` = DXT1 (1-bit punch-through alpha), `7` = DXT1 (opaque), `8` = DXT3, `9` = DXT5.
- **3D Models (`.o3d`)**:
  - `lodGroups[0]` selects LOD0 `gmObjects[objIndex .. objIndex + objCount]`.
  - Rigid vertex stride = **32 B** (`pos[12], normal[12], uv[8]`); Skinned vertex stride = **44 B** (`pos[12], w0[4], w1[4], bone0[2], bone1[2], normal[12], uv[8]`).
  - `indicesData` contains `u16` indices global to the vertex buffer (subtract `vBufStart`). Per-`materialBlock` `usedBoneIndex`/`usedBoneCount` overrides `gmObject` bone palettes on >28-bone models.
  - Optional collision mesh when `hasColl == true`: `collVerticesData` (`12 B/vert`) + `collIndicesData` (`u16` triangles).
  - Weapon SFX force attachment points: `force1`..`force4` `{x, y, z}`.
- **Skeletons & Animations (`.chr` / `.ani`)**:
  - Per-bone keyframe buffer `frames` = `28 B/frame`: `Quaternion(x,y,z,w)` (16 B) + `Vector3(x,y,z)` (12 B), or static 64-byte `TM` matrix.
- **Worlds & Terrain (`.wld` / `.lnd`)**:
  - `.wld`: `size.{width, height}` (grid is `width*2 × height*2` tiles), `MPU` (meters per unit, `4` for Madrigal → tile size `MPU * 64 = 256` world units).
  - `.lnd`: `heightMap` (`65 × 65` `i16` heights), `lightMap` (`lightMapWidth × lightMapHeight × 4` RGBA), `layers[]` (`enable[64]`, `texture`, `lightX`, `lightY`), `waterHeight` (`64 × 8 B`: `f32 height, u16 type (2=water), u16 id`), `objects[]` (only `X` and `Z` multiply by `MPU`; `Y` is already in world units).
- **SFX (`.sfx`)**:
  - `frameCount` + `parts[]`: `type` (`1`=billboard, `2`=particle emitter, `3`=3D mesh, `4`=custom ring), `billType` (`1`/`3`=camera billboard, `2`=flat XZ, `4`=Euler 3D), `alphaType` (`2`/`3`=additive), `repeat` (loops pin at `60%..65%` of `lastKeyFrame`), `keys[]`.
- **Localization (`language/<lang>.bin`)**:
  - Root's first object maps lowercase keys (with `IDS_` prefix stripped) to UTF-8 strings.

---

## 3. WebSocket Frame Encryption & Integrity

### 3.1 9-Byte Frame Header

Every WebSocket binary message has a **9-byte unencrypted header** followed by the XOR-masked payload:

| Offset | Size | Type | Outgoing (C→S) | Incoming (S→C) |
|---:|---:|---|---|---|
| `0` | 1 | `u8` | Marker `0x1f` | Marker `0xb8` |
| `1` | 4 | `u32` | `payloadLength` | `payloadLength` (`== frame.Length - 9`) |
| `5` | 4 | `u32` | **Raw CRC-32C** of plaintext payload | Server checksum/header word |
| `9` | `N` | `u8[]` | `payload[i] ^ OutgoingXorKey[(i + 1) & 31]` | `ciphertext[i] ^ IncomingXorKey[(i + 1) & 31]` |

> Note: Index `i` is the 0-based byte offset **within the payload** (`frameOffset - 9`), so `(i + 1) & 31 == (frameOffset - 8) & 31`. Key byte index `0` is only reached at payload byte `i = 31` (`(31 + 1) & 31 = 0`).

### 3.2 32-Byte Rolling XOR Keys

```text
OutgoingXorKey (C->S, 32 bytes):
  2c 1f 37 8d 56 88 f4 8b  41 bc 74 ca b5 00 3f 6e
  82 3c b5 06 16 f1 c6 f3  fe 2e 7e 8f 87 89 55 8d

IncomingXorKey (S->C, 32 bytes):
  69 52 42 a5 c4 a6 d1 b6  39 d5 78 f5 ae ba fe 38
  ca a4 a2 67 08 58 d1 d6  03 d3 70 08 2f f3 36 cc
```

### 3.3 Frame Checksum (Raw CRC-32C / Castagnoli)

Used for **both** outgoing frame headers (`frame[5..9]`) and Tile Integrity (`0x643abc78`):
- **Polynomial (reflected)**: `0x82F63B78`
- **Initial value**: `0xFFFFFFFF`
- **Final XOR**: **NONE** (raw register value is written directly as LE `u32`)
- **Input**: Plaintext payload bytes (before XOR masking).

```csharp
uint crc = 0xFFFFFFFFu;
foreach (byte b in plaintext)
    crc = Crc32cTable[(crc ^ b) & 0xFF] ^ (crc >> 8);
```

### 3.4 Multi-Message Stream Framing

A single decoded S→C WebSocket frame may contain **one or many concatenated server messages** back-to-back inside `decoded[9..]`. Parsers must loop `while (reader.Remaining > 0)` reading each `u32 opcode` and its exact body length.

---

## 4. Authentication, Pre-Game & Session Lifecycle

### 4.1 Web Auth Providers & Token Types

Official web endpoints:

| Provider | URL | Result Token |
|---|---|---|
| Google | `https://universe.flyff.com/sniegu/auth/login/google?method=web` | 128-char `AuthToken` |
| Facebook | `https://universe.flyff.com/sniegu/auth/login/facebook?method=web` | 128-char `AuthToken` |
| Apple | `https://universe.flyff.com/sniegu/auth/login/apple?method=web` | 128-char `AuthToken` |
| Email (Web) | `https://universe.flyff.com/sniegu/auth/weblogin?method=web` | 128-char `AuthToken` |
| PlayPark | `https://universe.flyff.com/sniegu/auth/login/playpark?method=web&domain=pp` | 128-char `AuthToken` |
| Guest | `https://universe.flyff.com/play` | 40-char session token (in `localStorage['game_client_sessions']`) |

- On account OAuth/Email logins, `/play` injects `window.AuthToken` (128 alphanumeric chars) inline. Blocking `https://universe.flyff.com/client/*` prevents the web WASM client from opening a conflicting WebSocket (`0x0106 code=4`).
- **Direct Email Password Encryption**:
  - Cipher: **AES-192-ECB** with **PKCS#7** padding
  - 24-byte ASCII key: `@K['SU:3M~8D}s9&)K2TeGYf`
  - Passed as `extraBytes` in `0x0101` (`LobbyLogin`) and `0x0102` (`GameLogin`), with the email address in the `authToken` string field.

### 4.2 Client Version Header, Heartbeat & `ClientInfo`

```text
ClientProtocolVersion = 0x00101801
ClientStampA          = 0x20be42db
ClientStampB          = 0xef8c6cff
HeartbeatPayload (8B) = 00 01 00 00  3c 00 00 00   // opcode 0x0100 + u32 60
ClientInfo format     = "WD <User-Agent> - ID <8..15-char alphanumeric client ID>"
```

### 4.3 Connection Flows

**Flow A — Standard Account (128-char `AuthToken` or Email + AES-192 Password):**
1. Connect to `wss://login-lb-universe.flyff.com/`.
2. Send `0x0101` (`LobbyLogin`). On `0x0100` Ack, reply with `HeartbeatPayload`.
3. Receive `0x0104` (`ServerList`), close lobby socket.
4. Connect to chosen server's `wss://...` URL from `0x0104`.
5. Send `0x0102` (`GameLogin`) with `worldKey = server.ServerId`. Reply to `0x0100` Ack with `HeartbeatPayload`.
6. Receive `0x0107` (`CharacterList`).
7. Send `0x643abc02` (`EnterWorld`) with `characterId`, `channelIndex`, `clientInfo`, `language`.
   - If the server responds with `0x00000105` (server still finishing prior logout/transition), resend `0x643abc02` after `~2200 ms`.

**Flow B — Saved Session / Guest Resume (40-char Session Token):**
1. Connect to `wss://login-lb-universe.flyff.com/`, send `0x0101` with empty token (`""`) and empty `extraBytes` to obtain current server WebSocket URLs (`0x0104`).
2. Connect directly to the matching game server `wss://...` URL.
3. Send `0x0103` (`ResumeSession`) with `worldKey = server.ServerId`, `flag = 0`, `field = 5`, `sessionToken`, `clientInfo`, `language`.
4. Upon entering the world, the server rotates the 40-char session token in `0x643aa801` (`CharacterAnchor`) — persist the new token for subsequent resumes.

**World Entry Handshake (Both Flows):**
1. Receive `0x643aa801` (`CharacterAnchor`) → store `PlayerKey`, rotated `SessionToken`, initial `Position`, and **reset `ActionTailGenerator` to `Sentinel`**.
2. Receive `0x643aa802` (`EntityState`, `Kind == 5`, `Key == PlayerKey`) → player entity hydrated.
3. Immediately send the **World Ready burst**:
   - `0x643abcde` (4 B, empty body)
   - `0x643a987d` (4 B, empty body)
   - `0x643abc78` (**Tile Integrity** for the player's current tile, §5.2)

**Rejection Codes (`0x0106` — `u32 errorCode`):**
- `4`: Account/session already connected elsewhere.
- `11`: Guest / saved session expired.
- `19`: Previous session still disconnecting (retry briefly).

### 4.4 Pre-Game Packet Layouts

| Opcode | Direction | Wire Layout |
|---|---|---|
| `0x0101` | C→S | `u32 0x0101`, `u32 protoVer`, `u32 stampA`, `u32 stampB`, `u8 0`, `string tokenOrEmail`, `blob encryptedPwdOrEmpty` |
| `0x0102` | C→S | `u32 0x0102`, `u32 protoVer`, `u32 stampA`, `u32 stampB`, `u32 worldKey`, `u32 selector(0)`, `string tokenOrEmail`, `blob encryptedPwdOrEmpty` |
| `0x0103` | C→S | `u32 0x0103`, `u32 protoVer`, `u32 stampA`, `u32 stampB`, `u32 worldKey`, `u8 flag(0)`, `u32 field(5)`, `string sessionToken40`, `string clientInfo`, `string language` |
| `0x643abc02` | C→S | `u32 0x643abc02`, `u32 charId`, `u32 channelIndex`, `u32 5`, `string clientInfo`, `string language` |
| `0x0104` | S→C | `u32 0x0104`, `u8 flag`, `blob` containing: `u32 serverCount`, per server: `u32 serverId`, `u32 clusterType`, `u32 region (0=US,1=EU,2=Asia,3=Global)`, `string url`, `string name`, `string desc`, `u8 flagA`, `u8 flagB`, `u32 minLevel`, `u32 chCount`, per channel: `u32 chId`, `string chName`, `u32 loadState (0..2)`, `u8 isPk`, `u8 isBusy`, `u8 pad1`, `u8 pad2`, `u8 isDisabled` |
| `0x0107` | S→C | `u32 0x0107`, `blob charData`, `u32 maxSlots`, `u32 charCount`. Inside `charData`, per char: `u32 charId`, `string name`, `u32 headMesh`, `u32 hairMesh`, `u8 r,g,b`, `u32 gender (0=M,1=F)`, `u32 level`, `u32 job`, `u32 str,sta,dex,int`, `u32 slot`, `u8 verByte`, `u32 eqCount`, per equip: `u8 ver`, `u8 slot`, `i32 itemId`, `u32 flags`, `u8 enh`, `[i32 lookId if ver>1]` |

---

## 5. Anti-Cheat Mechanisms

### 5.1 Action Packet 64-Bit Rolling PRNG Wire Tail (`0x643abc04`)

Every C→S `0x643abc04` player action packet ends with an 8-byte (`u64`) integrity tail verified by the server. Sending a static or desynchronized tail causes actions to be silently ignored or rejected.

**Constants:**
```text
Sentinel = 0x728662c5a9937b9a
WireXor  = 0x5364a58273ee31c3
```

**State lifecycle:**
- Initialize `_state = Sentinel`.
- **Reset `_state = Sentinel`** whenever the server sends `0x643aa801` (`CharacterAnchor`, i.e., world entry, channel change, or teleport).

**Algorithms (all arithmetic is unsigned 64-bit wrapping):**
```csharp
ulong Seed(ulong playerKey)
{
    ulong c = playerKey * playerKey;
    c = ((c >> 33) ^ c) * 0xff51afd7ed558ccdUL;
    c = ((c >> 33) ^ c) * 0xc4ceb9fe1a85ec53UL;
    c = (c >> 33) ^ c;
    return c == Sentinel ? Sentinel + 1UL: c;
}

ulong Step(ulong g)
{
    ulong f = g * 0x369dea0f31a53f85UL + 0x255992d382208b61UL;
    f ^= f >> 21;
    f ^= f << 37;
    f ^= f >> 4;
    f = (f * 0x422e19e1d95d2f0dUL) ^ (f * 0x9e1d95d2f0d00000UL);
    f ^= f >> 41;
    f ^= f << 5;
    return f == Sentinel ? Sentinel + 1UL: f;
}
```

**Per-action selection rule:**
- **Non-stepping actions** (WASM bitmask `0x04808000` → action bytes **`15`, `23`, `26`**):
  - Emit `Seed(playerKey) ^ WireXor` **without** modifying `_state`.
- **All other actions** (e.g. `0=MoveTo`, `1=Stop`, `3=Motion/Sit`, `4=SelectTarget`, `5=UseSkill`, `17=MeleeAttack/Loot`):
  - `g = (_state == Sentinel) ? Seed(playerKey): _state`
  - `_state = Step(g)`
  - Emit `g ^ WireXor`

### 5.2 Anti-Cheat Map / Tile Integrity (`0x643abc78`)

Before moving or acting inside a terrain tile, the server expects proof that the client loaded the genuine `.wld` and `.lnd` collision/map assets.

**Coordinate & index math:**
- Load `world/<worldName>/<worldName>.wld` (e.g. `world/wdmadrigal/wdmadrigal.wld`, `worldId = 1`).
- `gridWidth = wld.size.width * 2`
- `tileSize = wld.MPU * 64` (`4 * 64 = 256.0` for Madrigal)
- `tileX = floor(pos.X / tileSize)`, `tileZ = floor(pos.Z / tileSize)`
- `tileIndex = gridWidth * tileZ + tileX`

**Checksum calculation:**
- Compute raw CRC-32C (§3.3) over the **inflated `%CJS` bytes** (not compressed `.bin` bytes!):
  - `worldCrc = Crc32C(inflatedBytes("world/<world>/<world>.wld"))`
  - `tileCrc  = Crc32C(inflatedBytes("world/<world>/<world><tileX:02d>-<tileZ:02d>.lnd"))`

**Wire packet (`20 bytes`):**

| Offset | Type | Value |
|---:|---|---|
| `0` | `u32` | `0x643abc78` |
| `4` | `u32` | `worldCrc ^ 0x355efd42` |
| `8` | `u32` | `tileCrc ^ 0xe0e8f727` |
| `12` | `u32` | `tileIndex` |
| `16` | `u32` | `worldId` (`1` = Madrigal) |

**Send timing:** Send once per unique `tileIndex` during World Ready (§4.3) and immediately **before** any `0x643abc04` action packet whenever the player enters a new tile.

### 5.3 Server Position Reconciliation (`0x643aa817` ↔ `0x643abc05`)

Whenever the server sends `0x643aa817` (`MoverState`) for the local `PlayerKey`, the client must:
1. Snap local position and heading to the authoritative server position (preventing collision/fence desync).
2. Immediately reply with `0x643abc05` (`MoverStateAck`, 4-byte empty-body packet).

---

## 6. Client → Server (C→S) Packet Reference

### 6.1 Action Envelope (`0x643abc04`)

All real-time movement, targeting, combat, motion, and skill actions share the `0x643abc04` envelope:

```text
u32    0x643abc04
f32    pos.X, pos.Y, pos.Z
u8     0x5a                    // fixed envelope tag
u8     argMask                 // bitmask of present 8-byte args (count = popcount(argMask))
u32    tick                    // client 60 Hz tick counter
u64    args[popcount(argMask)] // action-specific arguments
u8     action                  // action subtype byte
u64    wireTail                // ActionTailGenerator.NextWireTail(playerKey, action)
```

| `action` | `argMask` | `args[]` | Purpose |
|---:|---:|---|---|
| `0x00` | `0x07` | `[f32ToU64(dst.X), f32ToU64(dst.Y), f32ToU64(dst.Z)]` | Click-to-move destination (`f32` in low 32 bits, high 32 bits `0`) |
| `0x01` / `0x17` (`23`) | `0x01` | `[f32ToU64(headingDeg)]` | Keyboard walk stop (`1`) / walk forward (`23`, non-stepping tail) |
| `0x03` | `0x01` or `0x03` | `[motionId]` or `[motionId, stateFlags]` | Player motion (`motionId = 2` for `MOT_SIT` toggle) |
| `0x04` | `0x01` or `0x00` | `[targetKey]` (omitted if clearing target) | Select / clear entity target |
| `0x05` | `0x03` | `[(u64)(u32)skillId, targetKey (or u64.MaxValue)]` | Cast skill on target |
| `0x11` (`17`) | `0x01` or `0x00` | `[1]` (engage) or none (disengage) | Engage melee attack / loot ground item / interact (send `0x04` first) |

### 6.2 Standalone Gameplay Packets (C→S)

| Opcode | Raw ID | Size / Wire Layout | Purpose |
|---|---:|---|---|
| `0x00000100` | — | `u32 0x0100`, `u32 60` (8 B) | Keep-alive heartbeat / Ack reply |
| `0x643abcde` | — | `u32 0x643abcde` (4 B) | World-ready handshake step 1 |
| `0x643a987d` | — | `u32 0x643a987d` (4 B) | World-ready handshake step 2 |
| `0x643abc78` | `1144` | `u32 op`, `u32 wCrc^X`, `u32 tCrc^Y`, `u32 tileIdx`, `u32 worldId` | Anti-cheat Tile Integrity (§5.2) |
| `0x643abc05` | `1029` | `u32 0x643abc05` (4 B) | `MoverStateAck` reply to local `0x643aa817` |
| `0x643abc0a` | `1034` | `u32 op`, `u32 addStr`, `u32 addSta`, `u32 addDex`, `u32 addInt` | Allocate base stat points |
| `0x643aa81e` | `4126` | `u32 op`, `u32 count`, `count × (u32 skillId, u32 ptsAdded)` | Allocate skill points |
| `0x643abc10` | `1040` | `u32 op`, `u32 slotIndex`, `u32 flags(0)` | Use consumable / Blinkwing / scroll / equip or unequip bag slot |
| `0x643abc0d` | `1037` | `u32 0x643abc0d` (4 B) | Revive at nearest town Lodestar |
| `0x643a9800` | `8192` | `u32 op`, `string text`, `u32 channel(5)`, `u32 0` | Send chat message |
| `0x643a9851` | `8273` | `u32 op`, `u8 isTyping(0/1)` | Broadcast typing indicator |
| `0x643a9802` | `8194` | `u32 op`, `u32 tab(0..4)` | Sort inventory tab (`0`=All, `1..4`=category) |
| `0x643abc13` | `1043` | `u32 op`, `string key`, `u64 npcKey`, `i32 langId(0)`, `i32 questId(0)` | Talk to NPC (`key=""`) or click dialog link/quest button |
| `0x643aa947` | `4423` | `u32 op`, `u64 npcKey`, `i32 choiceId` | Select choice row from dialog `cmd=9` list |
| `0x643abc51` | `1105` | `u32 op`, `u64 npcKey` | Request Buff Pang free support buffs (`MMI_NPC_BUFF`, menu 74) |
| `0x643a9823` | `8227` | `u32 op`, `u64 npcKey` | Open NPC vendor shop (`MMI_TRADE`) |
| `0x643abc18` | `1048` | `u32 op`, `u32 shopSlot`, `u32 qty`, `u8 isCurrencyShop` | Buy item from open NPC shop |
| `0x643abc19` | `1049` | `u32 op`, `u32 invSlot`, `u32 qty` | Sell bag item to open NPC shop |
| `0x643abc32` | `1074` | `u32 op`, `u8 isRemote(0)` | Close open NPC shop |
| `0x643abc2d` | `1069` | `u32 op`, `i32 questId`, `u8 tracked(0/1)` | Track / untrack quest in HUD tracker (max 5) |
| `0x643a980f` | `8207` | `u32 op`, `i32 questId` | Abandon active quest |
| `0x643a9825` | `8229` | `u32 op`, `string name`, `u32 count`, `u8 offline`, `i32 skinSlot`, `i32 adSlot`, `count × (u32 invSlot, u32 shopSlot, u32 qty, u64 unitPrice)` | Open local player's Private Shop |
| `0x643a9826` | `8230` | `u32 0x643a9826` (4 B) | Close local player's Private Shop |
| `0x643a9827` | `8231` | `u32 op`, `u64 vendorEntityKey` | Inspect/open another player's Private Shop |
| `0x643a9828` | `8232` | `u32 op`, `u32 shopSlot(0..19)`, `u32 qty` | Buy item from viewed Private Shop |
| `0x643a9829` | `8233` | `u32 op`, `string message` | Send chat message in viewed/own Private Shop |
| `0x643abc33` | `1075` | `u32 0x643abc33` (4 B) | Leave/close viewed Private Shop (`f_zrg`, VT `301676`) |

### 6.3 Character Management & Session (C→S)

| Opcode | Raw ID | Size / Wire Layout | Purpose |
|---|---:|---|---|
| `0x643abc00` | `1024` | `u32 op`, `u32 characterId` (8 B) | Delete character (`f_ttl`) |
| `0x643abc01` | `1025` | `u32 op`, `u32 protoVer`, `u32 stampA`, `u32 stampB`, `string name`, `string password`, `u32 slot`, `u32 sex`, `u32 hairMesh`, `u32 hairColor`, `u32 headMesh`, `u32 channel`, `u32 const(5)`, `string clientInfo`, `string lang` | Create character (`f_csl`/`f_ped`/`f_ozf`) |
| `0x643abc03` | `1027` | `u32 0x643abc03` (4 B) | Logout to character select (`f_pzm`) |
| `0x643abc0b` | `1035` | `u32 op`, `u32 optionFlags` (8 B) | Update 23-bit gameplay option bitmask (`f_lfl`) |
| `0x643a989a` | `8346` | `u32 op`, `u32 channelIndex` (8 B) | Switch server channel (`ids_ui_charinfo_channel`) |

### 6.4 Friends, Messenger, Blocking, Cheer & Couple (C→S)

| Opcode | Raw ID | Size / Wire Layout | Purpose |
|---|---:|---|---|
| `0x643a980c` | `8204` | `u32 op`, `u32 targetCharId` (8 B) | Send friend request (`f_vvr`) |
| `0x643abc23` | `1059` | `u32 op`, `u32 inviterCharId`, `u32 response` (12 B) | Respond to friend invite (`1`=Accept, `2`=AutoDecline/Busy, `3`=Decline; `f_yxj`/`f_gyj`/`f_qxj`) |
| `0x643a980d` | `8205` | `u32 op`, `u32 friendCharId` (8 B) | Remove friend (`f_mwh`) |
| `0x643abc24` | `1060` | `u32 op`, `u32 status(0..6)` (8 B) | Set Messenger online status (`0`=Online..`6`=Offline; `f_uyh`) |
| `0x643abc25` | `1061` | `u32 op`, `u32 friendCharId`, `u8 blocked(0/1)` (9 B) | Toggle Messenger friend intercept/block (`f_nwh`) |
| `0x643abc26` | `1062` | `u32 0x643abc26` (4 B) | Open / sync Messenger friend list (`f_ryh`) |
| `0x643abc27` | `1063` | `u32 op`, `u32 friendCharId`, `string message` | Send private Messenger message (`f_gwh`) |
| `0x643abc21` | `1057` | `u32 op`, `u32 targetCharId` (8 B) | Block private messages from character (`ids_textclient_block_pm`) |
| `0x643abc5b` | `1115` | `u32 op`, `string playerName` | Block user chat (`ids_textclient_user_chatting_blocking`) |
| `0x643abc5c` | `1116` | `u32 op`, `string playerName` | Unblock user chat (`ids_textclient_user_chatting_unblocking`) |
| `0x643abc14` | `1044` | `u32 op`, `u64 targetEntityKey` (12 B) | Cheer targeted player (`f_pvr`) |
| `0x643a9803` | `8195` | `u32 op`, `u64 targetEntityKey` (12 B) | Inspect targeted player's equipment (`f_svr` → S→C `f_trn`) |
| `0x643a9838` | `8248` | `u32 op`, `u32 summonerCharId`, `u8 accept(0/1)` (9 B) | Respond to Summon Friend request (`f_hsn`/`f_gsn`) |
| `0x643a98aa` | `8362` | `u32 op`, `u8 allow(0/1)` (5 B) | Toggle Summon Friend acceptance |
| `0x643abcd4` | `1236` | `u32 op`, `u64 targetEntityKey`, `u32 ringInvSlot` (16 B) | Propose Couple to target player (`f_rll`) |
| `0x643abcd5` | `1237` | `u32 op`, `u32 proposerCharId`, `u8 accept(0/1)` (9 B) | Respond to Couple proposal (`f_exn`/`f_dxn`) |
| `0x643abcd6` | `1238` | `u32 op`, `u8 accept(0/1)` (5 B) | Respond to Couple teleport/action (`f_jxn`/`f_ixn`) |
| `0x643abcd7` | `1239` | `u32 op`, `u32 partnerCharId`, `u8 accept(0/1)` (9 B) | Respond to Couple skill/summon (`f_ryn`/`f_qyn`) |
| `0x643abcd8` | `1240` | `u32 0x643abcd8` (4 B) | Break up Couple (`f_xkl`) |
| `0x643abcd9` | `1241` | `u32 0x643abcd9` (4 B) | Claim Couple reward / request info (`f_fll`) |

### 6.5 Party & Party/Team Finder (C→S)

| Opcode | Raw ID | Size / Wire Layout | Purpose |
|---|---:|---|---|
| `0x643a9805` | `8197` | `u32 op`, `u32 targetCharId` (8 B) | Invite character to Party (`f_uvr`/`f_moc`) |
| `0x643abc1a` | `1050` | `u32 op`, `u32 inviterCharId`, `u32 response` (12 B) | Respond to Party invite (`1`=Accept, `2`=AutoDecline/Busy, `3`=Decline; `f_ign`/`f_jgn`/`f_hgn`) |
| `0x643abc1b` | `1051` | `u32 op`, `u32 memberCharId`, `u8 isKick(0/1)` (9 B) | Leave Party (`isKick=0`, `f_bdh`) or Kick member (`isKick=1`, `f_zch`) |
| `0x643a9807` | `8199` | `u32 op`, `u32 newLeaderCharId` (8 B) | Transfer Party leadership (`f_ndh`) |
| `0x643a9808` | `8200` | `u32 op`, `string partyName` | Upgrade to Advanced Party / rename Party (`f_cdh`) |
| `0x643a9809` | `8201` | `u32 op`, `u32 expMode` (8 B) | Set Party EXP distribution (`0`=Level, `1`=Contribution; `f_sdh`) |
| `0x643a980a` | `8202` | `u32 op`, `u32 lootMode` (8 B) | Set Party Item/Loot distribution (`0`..`3`; `f_rdh`) |
| `0x643abc1d` | `1053` | `u32 op`, `u32 partySkillId` (8 B) | Cast Party Skill (`f_er`) |
| `0x643abc11` | `1041` | `u32 0x643abc11` (4 B) | Accept Party Summon (`ids_ui_summon_party_confirm_title`) |
| `0x643a9843` | `8259` | `u32 op`, `u32 settingValue` (8 B) | Update Party finder/join setting (`f_qdh`) |
| `0x643a9845` | `8261` | `u32 0x643a9845` (4 B) | Request Party/Team Finder listing (`ids_ui_teamfinder_alldungeons`) |
| `0x643a9846` | `8262` | `u32 op`, `u32 partyId` (8 B) | Query Party Finder group details (`f_wkb`) |
| `0x643a9847` | `8263` | `u32 op`, `u32 partyId`, `u16 flags` (10 B) | Apply to join Party Finder group (`f_opf`/`f_tdg`) |
| `0x643a9848` | `8264` | `u32 op`, `u32 partyId` (8 B) | Cancel / close Party Finder entry (`f_mpf`) |

### 6.6 Guild, Guild Bank, Guild War & Guild Siege (C→S)

| Opcode | Raw ID | Size / Wire Layout | Purpose |
|---|---:|---|---|
| `0x643abc37` | `1079` | `u32 op`, `u64 npcEntityKey`, `i32 param(-1)` (16 B) | Create Guild at Guild NPC (`f_mur`) |
| `0x643abc2e` | `1070` | `u32 0x643abc2e` (4 B) | Disband Guild (`f_ihk` / `ids_ui_guilddismiss_title`) |
| `0x643a981a` | `8218` | `u32 op`, `u32 targetCharId` (8 B) | Invite player to Guild (`f_tvr`) |
| `0x643abc2f` | `1071` | `u32 op`, `u32 inviterCharId`, `u32 response` (12 B) | Respond to Guild invite (`1`=Accept, `3`=Decline; `f_ajp`/`f_zip`) |
| `0x643a984b` | `8267` | `u32 op`, `u32 guildId` (8 B) | Request to join Guild (`ids_ui_guild_joinquestion`) |
| `0x643a9810` | `8208` | `u32 op`, `string guildName`, `u32 param` | Set / change Guild name (`f_rgk`) |
| `0x643a9811` | `8209` | `u32 op`, `string notice`, `u8 noticeType` | Update Guild notice (`f_kgk`) |
| `0x643a9812` | `8210` | `u32 op`, `u32 logoId`, `u32 param` (12 B) | Set Guild logo (`f_ehk`) |
| `0x643a9813` | `8211` | `u32 op`, `u64 salaryPenya`, `u32 rank` (16 B) | Set Guild rank salary (`f_lfk`) |
| `0x643a9814` | `8212` | `u32 op`, `u32 powers[4]` (20 B) | Set Guild rank permissions/powers (`f_pfk`) |
| `0x643a9815` | `8213` | `u32 op`, `u32 memberCharId`, `i32 delta(+1/-1)` (12 B) | Promote (`+1`, `f_zek`) or demote (`-1`, `f_afk`) Guild member rank |
| `0x643a9816` | `8214` | `u32 op`, `u32 memberCharId`, `i32 delta(+1/-1)` (12 B) | Increment (`+1`, `f_yek`) or decrement (`-1`, `f_xek`) Guild member class |
| `0x643a9817` | `8215` | `u32 op`, `u32 memberCharId` (8 B) | Kick / leave Guild member (`f_vek`) |
| `0x643a9818` | `8216` | `u32 op`, `u32 newLeaderCharId` (8 B) | Transfer Guild leadership (`f_uek`) |
| `0x643a9819` | `8217` | `u32 op`, `u32 memberCharId`, `string nickname` | Set Guild member nickname (`f_rek`) |
| `0x643a981c` | `8220` | `u32 op`, `u64 penya`, `u8 usePxp`, `u32 itemCount`, `itemCount × u32 invSlot` | Contribute Penya / Quest Items to Guild (`f_pdk`) |
| `0x643a981d` | `8221` | `u32 op`, `u32 cloakIndex` (8 B) | Set Guild cloak (`f_edk` / `ids_textclient_guildcloak`) |
| `0x643a9849` | `8265` | `u32 op`, `u32 recruitingMode` (8 B) | Set Guild recruitment mode (`f_shk`) |
| `0x643a986a` | `8298` | `u32 op`, `u32 buffId`, `u32 amount` (12 B) | Donate toward Guild Buff (`ids_textclient_guildbuff_donate`) |
| `0x643a981b` | `8219` | `u32 op`, `u64 npcEntityKey` (12 B) | Open Guild Bank (`f_rtr`) |
| `0x643abc30` | `1072` | `u32 0x643abc30` (4 B) | Close Guild Bank (`f_bek`) |
| `0x643abc31` | `1073` | `u32 0x643abc31` (4 B) | Sort Guild Bank (`f_fek`) |
| `0x643a981e` | `8222` | `u32 op`, `u32 invSlot`, `u32 quantity` (12 B) | Deposit item into Guild Bank (`f_rck`/`f_sck`) |
| `0x643a981f` | `8223` | `u32 op`, `u32 bankSlot`, `u32 quantity` (12 B) | Withdraw item from Guild Bank (`f_tck`/`f_uck`) |
| `0x643a9820` | `8224` | `u32 op`, `u32 srcSlot`, `u32 dstSlot` (12 B) | Move item inside Guild Bank (`f_wck`) |
| `0x643a9821` | `8225` | `u32 op`, `u64 penya` (12 B) | Withdraw Penya from Guild Bank (`f_yck`) |
| `0x643a9836` | `8246` | `u32 op`, `string enemyGuildName` | Declare Guild War (`f_yfk`) |
| `0x643abc47` | `1095` | `u32 op`, `u32 enemyGuildId`, `u8 accept(0/1)` (9 B) | Respond to Guild War declaration (`f_qeq`/`f_geq`) |
| `0x643a9837` | `8247` | `u32 0x643a9837` (4 B) | Request Guild War truce/peace (`f_xfk`) |
| `0x643abc49` | `1097` | `u32 op`, `u8 accept(0/1)` (5 B) | Respond to Guild War peace offer (`f_ujq`/`f_kjq`) |
| `0x643abc48` | `1096` | `u32 0x643abc48` (4 B) | Surrender Guild War (`f_wfk`) |
| `0x643a983d` | `8253` | `u32 op`, `u64 npcKey`, `u64 bidPenya`, `u32 action` (24 B) | Apply / Cancel Guild Siege bid (`f_mzj`) |
| `0x643abc4b` | `1099` | `u32 op`, `u32 siegeType`, `u64 npcKey`, `u32 defenderCharId`, `u32 count`, `count × u32 memberCharId` | Submit Guild Siege lineup (`f_qak`) |
| `0x643abc4c` | `1100` | `u32 op`, `u64 npcKey`, `u32 siegeType` (16 B) | Enter Guild Siege arena (`f_gpr`) |
| `0x643a983f` | `8255` | `u32 op`, `u32 siegeType` (8 B) | Accept Guild Siege teleport (`f_csq`) |

### 6.7 Player Trade (C→S)

| Opcode | Raw ID | Size / Wire Layout | Purpose |
|---|---:|---|---|
| `0x643a982a` | `8234` | `u32 op`, `u64 targetEntityKey` (12 B) | Request 1:1 Player Trade (`f_yvr`) |
| `0x643abc35` | `1077` | `u32 op`, `u32 requesterCharId`, `u32 response` (12 B) | Respond to Trade request (`1`=Accept, `2`=AutoDecline, `3`=Decline; `f_ewm`/`f_fwm`/`f_dwm`) |
| `0x643a982d` | `8237` | `u32 op`, `u32 invSlot`, `u32 tradeSlot`, `u32 quantity` (16 B) | Put inventory item into trade window (`f_amf`) |
| `0x643a982e` | `8238` | `u32 op`, `u32 tradeSlot` (8 B) | Remove item from trade window (`f_dmf`) |
| `0x643a982c` | `8236` | `u32 op`, `u64 penya` (12 B) | Offer Penya in trade window (`f_bmf`) |
| `0x643a982f` | `8239` | `u32 0x643a982f` (4 B) | Lock / OK trade offer (`f_omf`) |
| `0x643abc36` | `1078` | `u32 0x643abc36` (4 B) | Unlock / un-OK trade offer (`f_pmf`) |
| `0x643a9830` | `8240` | `u32 0x643a9830` (4 B) | Final confirm trade (`f_xwm`) |
| `0x643a982b` | `8235` | `u32 0x643a982b` (4 B) | Cancel trade (`f_lmf`) |

### 6.8 Bank / Warehouse (C→S)

| Opcode | Raw ID | Size / Wire Layout | Purpose |
|---|---:|---|---|
| `0x643abc38` | `1080` | `u32 op`, `string oldPass`, `string newPass`, `u64 npcKey`, `u32 bankCharId` | Set or change Bank password (`f_akm`) |
| `0x643abc39` | `1081` | `u32 op`, `string password`, `u64 npcKey`, `u32 bankCharId` | Unlock Bank with password (`f_nkm`) |
| `0x643abc3a` | `1082` | `u32 0x643abc3a` (4 B) | Close Bank window (`f_wlm`) |
| `0x643a9831` | `8241` | `u32 op`, `u64 penya`, `u32 bankCharId` (16 B) | Deposit Penya into Bank (`f_glm`) |
| `0x643abc3b` | `1083` | `u32 op`, `u64 penya`, `u32 bankCharId` (16 B) | Withdraw Penya from Bank (`f_plm`) |
| `0x643abc3c` | `1084` | `u32 op`, `u64 penya`, `u32 srcBankCharId`, `u32 dstBankCharId` (20 B) | Transfer Penya between character Bank tabs (`f_elm`) |
| `0x643a9832` | `8242` | `u32 op`, `u32 invSlot`, `u32 quantity`, `u32 bankCharId` (16 B) | Deposit item into Bank (`f_ukm`/`f_zkm`/`f_xkm`) |
| `0x643a9833` | `8243` | `u32 op`, `u32 bankCharId`, `u32 bankSlot`, `u32 quantity` (16 B) | Withdraw item from Bank (`f_blm`/`f_alm`) |
| `0x643a9834` | `8244` | `u32 op`, `u32 bankCharId`, `u32 srcSlot`, `u32 dstSlot` (16 B) | Move item inside Bank tab (`f_hlm`) |
| `0x643abc3d` | `1085` | `u32 op`, `u32 srcBankCharId`, `u32 dstBankCharId`, `u32 srcSlot`, `u32 quantity` (20 B) | Transfer item between character Bank tabs (`f_dlm`) |

### 6.9 Mail / Post (C→S)

| Opcode | Raw ID | Size / Wire Layout | Purpose |
|---|---:|---|---|
| `0x643abc28` | `1064` | `u32 op`, `u64 npcEntityKey` (12 B) | Open / refresh Mailbox (`f_jur`/`f_nhk`) |
| `0x643abc29` | `1065` | `u32 op`, `u64 npcEntityKey`, `u32 mailId` (16 B) | Mark Mail as read (`f_qxg`) |
| `0x643abc2a` | `1066` | `u32 op`, `u64 npcKey`, `u64 penya`, `u32 attachCount`, `attachCount × (u32 invSlot, u32 qty)`, `string recipient`, `string title`, `string body` | Send Mail with optional Penya & item attachments (`f_kyg`/`f_tyg`) |
| `0x643abc2b` | `1067` | `u32 op`, `u64 npcEntityKey`, `u32 mailId` (16 B) | Take Mail Penya (`f_kwg`/`f_lwg`) |
| `0x643abc2c` | `1068` | `u32 op`, `u64 npcEntityKey`, `u32 mailId`, `u32 attachIndex` (20 B) | Take Mail item attachment (`f_bxg`) |
| `0x643abd0d` | `1293` | `u32 op`, `u64 npcEntityKey`, `u32 mailId` (16 B) | Take all Mail attachments + Penya (`ids_ui_postread_keep_pay_all`) |
| `0x643a980e` | `8206` | `u32 op`, `u64 npcEntityKey`, `u32 mailId` (16 B) | Delete Mail (`f_zwg`) |

### 6.10 Duel, Lord, Arena, Upgrades, Items, Pets & Housing (C→S)

| Opcode | Raw ID | Size / Wire Layout | Purpose |
|---|---:|---|---|
| `0x643a9835` | `8245` | `u32 op`, `u8 isPartyDuel`, `u64 betPenya`, `u64 targetEntityKey` (21 B) | Request 1v1 or Party Duel (`f_hor`/`f_ior`) |
| `0x643abc3e` | `1086` | `u32 op`, `u8 accept(0/1)`, `u8 isPartyDuel`, `u32 requesterCharId` (10 B) | Respond to Duel request (`f_bvn`/`f_dvn`/`f_cvn`) |
| `0x643a98a6` | `8358` | `u32 op`, `u32 lordSkillId`, `string targetName` | Cast Lord Skill (`f_sqc`/`f_rsi`) |
| `0x643a9854` | `8276` | `u32 0x643a9854` (4 B) | Request PvP Arena ranking (`ids_textclient_arena_ranking_loading`) |
| `0x643abc1e` | `1054` | `u32 op`, `Vec3 worldPos(12 B)`, `u8 flag` (17 B) | Drop / place ground position (`f_dor`/`f_duc`) |
| `0x643abc16` | `1046` | `u32 op`, `u32 invSlot`, `u32 action` (12 B) | Lock / unlock inventory item (`ids_ui_inventory_lock`) |
| `0x643abc72` | `1138` | `u32 op`, `u32 itemInvSlot`, `u32 scrollInvSlot`, `u32 bindLevel` (16 B) | Bind item (`f_pai`/`f_vai`) |
| `0x643abc73` | `1139` | `u32 op`, `u8 enabled(0/1)` (5 B) | Toggle EXP Stop (`f_xul`) |
| `0x643abc76` | `1142` | `u32 op`, `u64 npcKey`, `u32 itemSlot`, `u32 count`, `i32 materialSlot(-1)`, `u8 useMaterial` (25 B) | Safe Upgrade at NPC (`f_dbf`/`f_ebf`) |
| `0x643abc86` | `1158` | `u32 op`, `u32 cardSlotIdx`, `u64 npcKey`, `u32 itemInvSlot` (20 B) | Remove Piercing card at NPC (`f_qbf`/`f_rbf`) |
| `0x643abcd0` | `1232` | `u32 op`, `u32 jewelIdx`, `u64 npcKey`, `u32 itemInvSlot`, `u32 param` (24 B) | Remove Ultimate Jewel at NPC (`ids_textclient_removeultimatejewel_noselection`) |
| `0x643a984c` | `8268` | `u32 op`, `u32 itemSlot`, `u32 materialSlot`, `u8 flagA`, `u8 flagB` (14 B) | Query / perform Upgrade (`f_cum`) |
| `0x643abc7d` | `1149` | `u32 0x643abc7d` (4 B) | Trigger active Raised Pet skill (`f_skd`) |
| `0x643abca1` | `1185` | `u32 op`, `u32 presetIndex` (8 B) | Delete Housing preset (`f_hsj`) |
| `0x643abca2` | `1186` | `u32 op`, `string presetName` | Save Housing preset (`f_bsj`) |
| `0x643abca3` | `1187` | `u32 op`, `u32 presetIndex` (8 B) | Apply Housing preset (`ids_ui_housingpresetsapply_msgbox_info`) |

---

## 7. Server → Client (S→C) Packet Reference

### 7.1 World, Entities & Movement

| Opcode | Name | Body Layout (after `u32 opcode`) |
|---|---|---|
| `0x00000100` | `Ack` | Empty (0 B); reply with `HeartbeatPayload` |
| `0x643aa800` | `WorldState` | `blob data`, `u64 a2`, `u32 a8`, `u32 a9`, `u32 a10`, `u64 a3`, `u8 a44` |
| `0x643aa801` | `CharacterAnchor` | `u64 playerKey`, `string rotatedSessionToken`, `u32 fieldA`, `u32 fieldB`, `Vec3 pos` |
| `0x643aa802` | `EntityState` | `u64 key`, `blob stateBlob`, `u8 kind` (`4`=item drop, `5`=mover), `u32 fieldA` (`itemId` or `moverId`), `u32 fieldB`, `[u8 extra if kind==5]` (`extra==1` = live player; `0` = NPC/mob/offline vendor) |
| `0x643aa803` | `EntityRemove` | `u64 key`, `[optional blob]` |
| `0x643aa87b` | `EntityMove` | `u64 key`, `Vec3 pos`, `blob motionBlob` |
| `0x643aa817` | `MoverState` | `u64 key`, `blob data` (`f32 x, y, z, heading` at offsets `0..16`). Reply `0x643abc05` if local player |
| `0x643aa816` | `ActionBroadcast` | `Vec3 pos`, `u8 action`, `u8 argMask`, `u32 tick`, `u64 args[popcount(argMask)]`, `u64 entityKey`. Notable actions: `0x00`=MoveTo, `0x03`=Motion(`arg0=2` Sit), `0x20`=Attack swing(`arg0=target, arg3=combo`), `0x22`=Hit flinch, `0x23`=Loot pickup anim, `0x24`=Death anim, `0x29`=UseSkill(`arg0=skillId, arg1=lv, arg2=target`) |
| `0x643aa813` | `TimeSync` | `u64 serverTime`, `u64 offset`, `u32 tick`, `u8 flag` |
| `0x643aa87d` | `TaskbarBlob` | `blob` containing taskbar shortcuts (§8.6) |

### 7.2 Combat, Stats, Buffs, SFX & Progression

| Opcode | Name | Body Layout |
|---|---|---|
| `0x643aa818` | `Damage` | `u64 targetKey`, `u64 attackerKey`, `u32 flags`, `u32 amount` (`0x2`=miss, `0x8`=crit, `0x40`/`0x41`=crit/knock, `0x800`=parry) |
| `0x643aa819` | `Heal` | `u64 targetKey`, `u64 healerKey`, `u32 amount` |
| `0x643aa820` | `PointParam` | `u64 entityKey`, `i64 value`, `u32 paramId` (`1000`=Penya, `1001`=HP, `1002`=MP, `1003`=FP) |
| `0x643aa821` | `FullRestore` | `u64 entityKey` (restores HP/MP/FP to max) |
| `0x643aa805` | `SkillEffect` | `u64 casterKey`, `u64 targetKey`, `u32 skillId`, `u32 level` |
| `0x643aa806` | `CreateSfx` | `Vec3 pos`, `u64 targetKey`, `u32 sfxId` |
| `0x643aa80c` | `BuffApply` | `u64 targetKey`, `u32 kind`, `u32 skillOrItemId`, `u32 level`, `u64 pad1`, `u32 pad2`, `u64 casterKey`, `u64 durationMs` |
| `0x643aa80b` | `BuffRemove` | `u64 targetKey`, `u32 kind`, `u32 skillOrItemId` |
| `0x643aa81c` | `ItemCast` | `u64 entityKey`, `i32 itemId` (`-1`=done/cancel), `i32 slotIndex`, `u8 flag` |
| `0x643aa81b` | `JobChange` | `u64 entityKey`, `u32 jobId` (`0`=Vagrant, `1`=Merc, `2`=Acro, `3`=Assist, `4`=Mag, `6..13`=2nd jobs) |
| `0x643aa822` | `ExperienceUpdate` | `u64 exp`, `u64 deltaExp`, `u32 level`, `u32 f16`, `u32 prevMaxLv`, `u64 maxExp`, `i32 statPts[3]`, `i32 skillPts[4]` (64 B) |
| `0x643aa823` | `EntityLevel` | `u64 entityKey`, `u32 newLevel` |
| `0x643aa80f` | `BaseStatsUpdate` | `i32 str, sta, dex, int`, `u64 entityKey`, `i32 preset` |
| `0x643aa810` | `StatPointsUpdate` | `i32 statPoints`, `i32 preset` |
| `0x643aa81d` | `SkillReset` | `i32 preset` |
| `0x643aa81e` | `SkillLevelsUpdate` | `i32 skillPoints`, `u32 count`, `count × (i32 skillId, i32 level)` |

### 7.3 Inventory, NPC Dialogs, Shops, Quests, Private Shops & Chat

| Opcode | Name | Body Layout |
|---|---|---|
| `0x643aa824` | `CreateItem` | `blob itemBlob` (`f_rs(hasSerial: true)`), `u32 nSlots`, `i32 slots[nSlots]`, `u32 nCounts`, `i32 counts[nCounts]` |
| `0x643aa825` | `UpdateItem` | `u64 entityKey`, `i32 slotIndex`, `u8 updateType` (`0`/`6`=stack count; `<=0` removes slot), `i64 value` |
| `0x643aa828` | `EquipItem` | `u64 entityKey`, `i32 slotIndex`, `i32 itemId`, `i32 enh`, `i32 transmog`, `u8 flag`, `u32 extra` |
| `0x643a9801` | `MoveItem` | `i32 srcSlot`, `i32 dstSlot` |
| `0x643a9802` | `SortInventory` | `u32 tab` — server echoes opcode; client must execute deterministic local sort (§9.4) |
| `0x643aa80e` | `NpcDialog` | `u32 cmd`: `0`=AddLink, `3`=AddAnswerBtn, `6`=AddNewQuest, `7`=AddCurrentQuest (`string text, string key, i32 param`); `1`=RemoveKey(`string key`); `2`=SayRaw, `8`=SayLoc, `9`=AddChoice(`string text, i32 param`); `4`=Close, `5`=ClearAll (0 B); `10`=SelectChoice(`i32 idx`) |
| `0x643aa88d` | `NpcVoice` | `string soundFile` |
| `0x643a9823` | `OpenShop` | `u64 npcKey`, `blob inventoryBlob` |
| `0x643aa934` | `OpenShopEx` | `u64 npcKey`, `blob invBlob`, `u32 srvTime`, `u32 refItem`, `u32 refEnd`, `u32 curItem`, `u32 n`, `n × (i32 slot, i32 price)` |
| `0x643aa892` / `93` | `BuyBackAdd/Rem` | `blob itemBlob, u64 price` / `u32 index` |
| `0x643aa84e` / `50` / `90` | `QuestStart/Complete/Fail` | `i32 questId` |
| `0x643aa84f` | `QuestProgress` | Serialized `ActiveQuestProgress` (`questId`, `state`, `timer`, `killCounts[]`) |
| `0x643a980f` | `QuestRemove` | `u32 mode`, `[i32 questId if mode == 0]` |
| `0x643a9825` / `26` | `PlayerShopOpen/Close` | `string shopName, u64 entityKey` / `u64 entityKey` |
| `0x643a9827` | `ViewedVendorShop` | `u64 vendorKey`, `u32 ownerCharId`, `u32 rev`, `u32 slotCount`, `blob itemsBlob` (§8.5) |
| `0x643a9828` | `VendorSlotUpdate` | `i32 shopSlot`, `i32 remainingQty` |
| `0x643a9829` / `2b` | `VendorChat` / `ForceClose` | `string sender, string msg` / 0 B |
| `0x643aa85c` | `VendorSaleLog` | `u32 buyerCharId`, `i32 qty`, `i32 itemId`, `u64 totalPrice` |
| `0x643a9800` | `ChatBroadcast` | `string text`, `u32 channel` (`0xffffffff`=mob speech bubble), `u8 itemLinkCount`, `[u64 senderKey if itemLinkCount==0]` |
| `0x643aa83e` | `GlobalChat` | `string text`, `u32 channel`, `u8 itemLinkCount`, `string senderName`, `u64 senderKey`, `u32 chatKind (0..5)` |
| `0x643aa848` | `DefinedText` | `string locKey`, `blob argsBlob`, `u8 r, g, b` |

*(Auxiliary fixed-size telemetry opcodes that must be skipped to preserve stream alignment: `0x643aa807` 0 B; `0x643aa846/47/51/5b/92a` 4 B; `0x643aa871/92c` 8 B; `0x643aa874` 9 B; `0x643aa86f/70/73` 12 B; `0x643aa81a/72/b3/92b` 16 B; `0x643aa826` 20 B; `0x643aa852` 22 B; `0x643aa84a` `string+blob`; `0x643aa910` `u32+blob`; `0x643aa8fe` `u32 n + n×3 strings`.)*

---

## 8. Binary Blobs (Entities, Inventory, Equipment, Quests, Vendors, Taskbar)

### 8.1 Dropped Ground Item Blob (`0x643aa802`, `Kind == 4`)

- Position: `f32 (x, y, z)` at byte offsets `12..24`.
- Header skip: `cursor = 38`; if `(blob[37] & 1) != 0`, `cursor += 182` (optional motion state); `cursor += 8` (timer).
- Item record: `ReadItem(blob, ref cursor, hasSerial: true)` (§8.3) extracts exact `itemId` and `stackCount`.

### 8.2 Mover / Player / NPC Blob (`0x643aa802`, `Kind == 5`)

1. **Base Transform Header**:
   - `+0`: `u32 characterId`; `+16..28`: `Vec3 pos`; `+32`: `f32 heading`.
   - `cursor = 42`; if `(blob[41] & 1) != 0`, `cursor += 182`; `cursor += 8`.
2. **Obfuscated HP/MP Triplet (`12 B`)**:
   - Read three `u32` words `(h, g, k)`:
     ```text
     HP = (i32)(h ^ k)
     MP = (i32)(g ^ k)
     ```
3. **Nameplate Color & FP (`23 B`)**:
   - `u8 nameR, nameG, nameB` (red indicates aggressive mob), `i32 fp`, `16 B` padding/extra ints.
4. **Stat Adjustment (`adj`/`chg`) Table**:
   - **Local player only** (`isPlayer == true`): **1,536 bytes** = `i32 adj[192]` (`+0..767`) followed by `i32 chg[192]` (`+768..1535`).
     - Key indices: `0`=STR, `1`=DEX, `2`=INT, `3`=STA, `4`=SPEED, `5`=ATKSPD, `6`=ATKSPD_RATE, `44`=HP_MAX, `53`=HP_MAX_RATE.
   - **All other movers** (remote players, NPCs, mobs, offline vendors): **192 bytes** = `24 × (i32 adj, i32 chg)` sparse pairs (`1`=DEX, `4`=SPEED, `5`=ATKSPD, `6`=ATKSPD_RATE).
5. **Active Buff List**:
   - `u8 ver`, `u32 buffCount`, per buff: `u32 kind`, `u8 hVer`, `u32 id`, `u32 level`, `remMs` (`i64` if `hVer >= 2` else `u32`), plus optional versioned trailers (`+8` if `hVer >= 3`, `+4` if `hVer >= 4`, `+4` if `hVer >= 5`, `+4` if `hVer >= 6`).
6. **Optional Private Shop Title & 9-Byte Trailer**:
   - `u8 hasShop`; if bit 0 set: `string shopTitle`. Then `9 B` (`u32 + u8 + u32`).
7. **Branch by `EntityExtra`**:
   - **NPC / Monster / Offline Vendor (`!isPlayer && EntityExtra != 1`)**:
     - `string characterKey` (e.g. `"MaFl_Lui"`), `5 B`, `u8 hasDialog`, `10 B`, `string customName`, `i32 ownerCharId`, `u8 hasPlayerAppearance`.
     - If `hasPlayerAppearance & 1` (Offline Player Vendor): `i32 hairMesh`, `i32 headMesh`, `u8 hairRGB[3]`, `u8 eqVer`, Equipment Table (§8.4).
   - **Live Player (`isPlayer || EntityExtra == 1`)**:
     - `i32 sex (0=M, 1=F)`, `string name`.
     - Relative to `afterName`: `+0` `i32 level`, `+4` `i32 hairMesh`, `+8` `i32 headMesh`, `+12..14` `u8 hairRGB[3]`, `+23` `i32 job`, `+47` `i32 statPts`, `+64` `i32 statPage (0..2)`, `+76/88/100/112 + statPage*4` = `STR/DEX/INT/STA`.
     - At `afterName + 125`: Equipment Table (§8.4) → Guild block (`u32 guildId`; if `!= 0`: `string + 6 B`) → `u32` → Inventory container (§8.3) → `i32 realFp` → `i64 penya`.
     - **Local Player Trailer** (`Timers` sparse table + `13 B` + `125 B` block):
       - `+0`: `i64 maxExp`, `+8`: `i64 exp`, `+37`: `i32 activeSkillPreset (0..3)`, `+81 + preset*4`: `i32 skillPts`, `+97`: `i32 statPts0`.
       - `+125`: Skill levels per preset → Skill cooldowns → Motion cooldowns → Titles → Active / Completed / Tracked / Failed Quests.

### 8.3 Inventory Container (`f_nia`) & Item Serialization (`f_rs`)

- **Container header (`13 B`)**: `u8 ver`, `u32 bagSize`, `u32 equipSize`, `u32 itemCount`, followed by `itemCount × (i32 slotIndex, Item(hasSerial: true))`.
- **Versioned Item (`u8 k`)**:
  - `i32 itemId`, `i32 abilityOpt`, `i32 durability`, `u8 flags[2]`, version-gated option blocks (`k >= 9..15`), piercing cards (`u32 n1 + n1 × u32`), `k < 24` extra `u32`, `k >= 11` random opts (`u32 n2 + n2 × u64`), optional raised pet (`u8 flag`, `SkipPet`), `k >= 16` sockets/opts, `k >= 17` optional nested bag container.
  - **`hasSerial` block** (present in inventory & ground drops, absent in private shop listings): `i32 stackCount` followed by `(k < 8 ? 4: 0) + 29` trailing serial/bound bytes.
  - Trailing `k >= 18..23` stat/custom-name/collection blocks.

### 8.4 Equipment Table (`f_yxa`)

```text
u32  eqCount (<= 31)
Entry[eqCount]:
  u8   ver
  u8   slot              // 2=Suit, 4=Gauntlets, 5=Boots, 6=Helmet, 8=Cloak, 9/11=Shield, 10=Weapon, 12=Mask, 13=Ride, 19..23=Jewelry, 26..30=Fashion/Costume
  i32  itemId
  u32  rawEnh            // b0=upgradeLv, (b1&1)=newGlow, b2=elemType(1..5), b3=elemLv(0..10)
  u8   flag              // bit 0 hides the slot visually
  [i32 transmogId if ver > 1]
```

### 8.5 Viewed Private Shop Items Blob (`0x643a9827`)

- Repeat `min(slotCount, 20)` times: `u8 present`; if bit 0 set: `ReadItem(hasSerial: false)`, `i32 qty`, `i32 shopSlot (0..19)`, `u64 unitPrice`.

### 8.6 Taskbar Shortcuts Blob (`0x643aa87d`)

- Header `u32` + two preamble tables (`count1`, `count2`) + optional 28-byte block + `u8` + `u32 shortcutCount`.
- Each shortcut: `u8 ver`, `i32 slotKey (0..539)`, `i32 typeVal`, `i32 objectId`, `string text`, `[i32 preset (0..3) if ver > 1]`.
- Slot decoding: `page = slotKey / 60`, `rem = slotKey % 60`, `bar = (rem >= 40) ? 4: (rem / 10)`, `slot = (rem >= 40) ? (rem - 40): (rem % 10)`.

---

## 9. Deterministic Gameplay & Sync Formulas

### 9.1 Run Speed (`f_mge`)

- If `chgSpeed != int.MaxValue`, speed is `0` (rooted).
- Otherwise `worldUnitsPerSec = mover.speed * 60.0 * max(0.1, 1.0 + adjSpeed * 0.001)` (player base `mover.speed = 0.116` → `6.96 u/s`).

### 9.2 Attack Speed (`f_fsb`)

- `raw = min(187.5, weaponSpeed * (totalDex * 4.0 + level * 0.125) + jobAtkSpd)` (bare hands `0.07`, default `jobAtkSpd = 72.0`).
- `aspd = AttackSpeedTable[clamp((int)raw / 10, 0, 17)] + 25.0 / (200.0 - (int)raw) + dstAtkSpd / 1000.0`, scaled by `1 + dstAtkSpdRate / 100.0` if `> 0`, clamped to `[0.1, 2.0]`. Attack animations play at `30.0 * aspd` FPS.

### 9.3 Max HP (`f_ahq`)

- `baseHp = (int)(((totalSta * 0.01 + 1.0) * jobFactorMaxHp * level * 20.0) + 150.0)`
- `maxHp = (int)((baseHp + adjHpMax) * (1.0 + adjHpMaxRate / 100.0))`

### 9.4 Deterministic Inventory Sort (`0x643a9802`)

The server echoes `0x643a9802(tab)` without re-sending inventory slots; both client and server apply the identical sort:
1. Filter bag slots `0..241` matching `tab` (`0`=All, `1`=General, `2`=Pets `kind1∈{18,19}`, `3`=Fashion `kind1=4` or `kind2∈{2115,2130,2131}`, `4`=Quest `kind1∈{11,25}`).
2. Sort by **`(Rarity DESC, Kind2 ASC, ItemId ASC, OrigSlot ASC)`**.
3. Merge adjacent stacks sharing `ItemId` up to `StackMax`, then compact into `0..241` (for `tab == 0`) or back into the tab's original sorted slot indices (for `tab > 0`), remapping any `ShortcutType.Item` taskbar slots to their new bag indices.

### 9.5 Server Game Clock (`f_efs`)

From `0x643aa813` (`TimeSync`):
- `ticks = (offset + tick) + elapsedRealMs * 10` (10 ticks per real millisecond → 1 game second per 10,000 ticks, 24-hour cycle = `864,000,000` ticks).

---

## 10. Complete WASM Packet Registry Architecture

Every packet class in the web client WASM binary shares a uniform 8-slot C++ vtable (`vt[2]=Deserialize`, `vt[3]=Serialize`, `vt[4]=IsValid`, `vt[5]=Handle`, `vt[6]=RateLimitMs`, `vt[7]=GetRawId`). All outbound packets are serialized by `f_dg`, and all inbound S→C packets are registered by `f_mhs` into the dispatch hash map at `399140`.

```text
wireOpcode = (rawId > 1023) ? (rawId ^ 0x643ab800): rawId
```

Full extraction of the web client WASM binary yields **960 packet vtables** spanning **827 unique wire opcodes**:

| Band | Raw ID Range | Wire Opcode Range | Count | Direction & Role |
|---|---|---|---:|---|
| Pre-Game | `256..264` | `0x00000100..0x00000108` | 9 | Lobby login, server list, game login, saved session resume, char list, error/kick (`0x0106`) |
| Client → Server | `1024..1303` | `0x643abc00..0x643abd17` | 275 | Pure C→S gameplay, social, guild, bank, mail, trade, upgrade, pet, housing, anti-cheat requests |
| Server → Client | `4096..4455` | `0x643aa800..0x643aa967` | 360 | Pure S→C world state, entity snapshots, combat/damage/buffs, dialogs, shops, notifications |
| Bidirectional | `8192..8385` | `0x643a9800..0x643a98c1` | 183 (316 vtables) | Shared request/response or echo opcodes (chat, sort, party/friend/guild/trade/bank/vendor/war/siege/channel/duel) |

