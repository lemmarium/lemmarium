module
public meta import Lean

namespace Lemmarium.Crypto

public meta def sha256K : Array UInt32 := #[
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]

public meta def rotr32 (x : UInt32) (n : UInt32) : UInt32 :=
  (x >>> n) ||| (x <<< (32 - n))

public meta def pushU32BE (buf : ByteArray) (v : UInt32) : ByteArray :=
  buf
    |>.push ((v >>> 24).toUInt8)
    |>.push ((v >>> 16).toUInt8)
    |>.push ((v >>> 8).toUInt8)
    |>.push (v.toUInt8)

public meta def pushU64BE (buf : ByteArray) (v : UInt64) : ByteArray :=
  buf
    |>.push ((v >>> 56).toUInt8)
    |>.push ((v >>> 48).toUInt8)
    |>.push ((v >>> 40).toUInt8)
    |>.push ((v >>> 32).toUInt8)
    |>.push ((v >>> 24).toUInt8)
    |>.push ((v >>> 16).toUInt8)
    |>.push ((v >>> 8).toUInt8)
    |>.push (v.toUInt8)

public meta def sha256 (msg : ByteArray) : ByteArray := Id.run do
  let bitLen : UInt64 := msg.size.toUInt64 * 8
  let mut padded := msg.push 0x80
  while (padded.size % 64) != 56 do
    padded := padded.push 0x00
  padded := pushU64BE padded bitLen
  let mut h0 : UInt32 := 0x6a09e667
  let mut h1 : UInt32 := 0xbb67ae85
  let mut h2 : UInt32 := 0x3c6ef372
  let mut h3 : UInt32 := 0xa54ff53a
  let mut h4 : UInt32 := 0x510e527f
  let mut h5 : UInt32 := 0x9b05688c
  let mut h6 : UInt32 := 0x1f83d9ab
  let mut h7 : UInt32 := 0x5be0cd19
  let numBlocks := padded.size / 64
  for blk in [:numBlocks] do
    let base := blk * 64
    let mut w : Array UInt32 := Array.replicate 64 0
    for i in [:16] do
      let off := base + i * 4
      let b0 := (padded.get! off).toUInt32
      let b1 := (padded.get! (off + 1)).toUInt32
      let b2 := (padded.get! (off + 2)).toUInt32
      let b3 := (padded.get! (off + 3)).toUInt32
      w := w.set! i ((b0 <<< 24) ||| (b1 <<< 16) ||| (b2 <<< 8) ||| b3)
    for i in [16:64] do
      let w15 := w[i - 15]!
      let w2 := w[i - 2]!
      let s0 := (rotr32 w15 7) ^^^ (rotr32 w15 18) ^^^ (w15 >>> 3)
      let s1 := (rotr32 w2 17) ^^^ (rotr32 w2 19) ^^^ (w2 >>> 10)
      w := w.set! i (w[i - 16]! + s0 + w[i - 7]! + s1)
    let mut a := h0
    let mut b := h1
    let mut c := h2
    let mut d := h3
    let mut e := h4
    let mut f := h5
    let mut g := h6
    let mut h := h7
    for i in [:64] do
      let S1 := (rotr32 e 6) ^^^ (rotr32 e 11) ^^^ (rotr32 e 25)
      let ch := (e &&& f) ^^^ ((~~~e) &&& g)
      let temp1 := h + S1 + ch + sha256K[i]! + w[i]!
      let S0 := (rotr32 a 2) ^^^ (rotr32 a 13) ^^^ (rotr32 a 22)
      let maj := (a &&& b) ^^^ (a &&& c) ^^^ (b &&& c)
      let temp2 := S0 + maj
      h := g
      g := f
      f := e
      e := d + temp1
      d := c
      c := b
      b := a
      a := temp1 + temp2
    h0 := h0 + a
    h1 := h1 + b
    h2 := h2 + c
    h3 := h3 + d
    h4 := h4 + e
    h5 := h5 + f
    h6 := h6 + g
    h7 := h7 + h
  let mut out := ByteArray.emptyWithCapacity 32
  out := pushU32BE out h0
  out := pushU32BE out h1
  out := pushU32BE out h2
  out := pushU32BE out h3
  out := pushU32BE out h4
  out := pushU32BE out h5
  out := pushU32BE out h6
  out := pushU32BE out h7
  out

public meta def hexDigit (n : UInt8) : Char :=
  if n < 10 then Char.ofNat (48 + n.toNat) else Char.ofNat (87 + n.toNat)

public meta def toHex (ba : ByteArray) : String := Id.run do
  let mut s := ""
  for i in [:ba.size] do
    let b := ba.get! i
    s := s.push (hexDigit (b >>> 4))
    s := s.push (hexDigit (b &&& 0x0f))
  s

public meta def sha256Hex (msg : ByteArray) : String :=
  toHex (sha256 msg)

public meta def sha256StrHex (s : String) : String :=
  toHex (sha256 s.toUTF8)

public meta def hexVal (c : Char) : UInt8 :=
  let n := c.toNat
  if n >= 48 && n <= 57 then (n - 48).toUInt8
  else if n >= 97 && n <= 102 then (n - 87).toUInt8
  else if n >= 65 && n <= 70 then (n - 55).toUInt8
  else 0

public meta def fromHex (s : String) : ByteArray := Id.run do
  let cs := s.toList.toArray
  let mut out := ByteArray.emptyWithCapacity (cs.size / 2)
  let mut i := 0
  while i + 1 < cs.size do
    let hi := hexVal cs[i]!
    let lo := hexVal cs[i + 1]!
    out := out.push ((hi <<< 4) ||| lo)
    i := i + 2
  out

public meta def byteArrayLt (a b : ByteArray) : Bool := Id.run do
  let m := min a.size b.size
  for i in [:m] do
    let x := a.get! i
    let y := b.get! i
    if x < y then return true
    if x > y then return false
  return a.size < b.size

public meta def utf8Lt (a b : String) : Bool :=
  byteArrayLt a.toUTF8 b.toUTF8

-- Minimal big-endian bytes for Nat (0 -> empty ByteArray)
public meta def natToMinimalBE (n : Nat) : ByteArray := Id.run do
  if n == 0 then return ByteArray.empty
  let mut rev : Array UInt8 := #[]
  let mut cur := n
  while cur > 0 do
    rev := rev.push (cur % 256).toUInt8
    cur := cur / 256
  let mut out := ByteArray.emptyWithCapacity rev.size
  for i in [:rev.size] do
    out := out.push rev[rev.size - 1 - i]!
  out

-- RFC 8949 §4.2.1 Canonical CBOR encoder
public meta inductive CborVal where
  | null
  | bool (b : Bool)
  | uint (n : UInt64)
  | bstr (bs : ByteArray)
  | tstr (s : String)
  | arr (xs : Array CborVal)

public meta def pushCborHead (buf : ByteArray) (major : UInt8) (n : UInt64) : ByteArray :=
  let m := major <<< 5
  if n < 24 then
    buf.push (m ||| n.toUInt8)
  else if n < 256 then
    buf.push (m ||| 24) |>.push n.toUInt8
  else if n < 65536 then
    buf.push (m ||| 25) |>.push (n >>> 8).toUInt8 |>.push n.toUInt8
  else if n < 4294967296 then
    pushU32BE (buf.push (m ||| 26)) n.toUInt32
  else
    pushU64BE (buf.push (m ||| 27)) n

public meta partial def encCborInto (buf : ByteArray) (v : CborVal) : ByteArray :=
  match v with
  | .null => buf.push 0xf6
  | .bool false => buf.push 0xf4
  | .bool true => buf.push 0xf5
  | .uint n => pushCborHead buf 0 n
  | .bstr bs =>
      let b := pushCborHead buf 2 bs.size.toUInt64
      b ++ bs
  | .tstr s =>
      let bs := s.toUTF8
      let b := pushCborHead buf 3 bs.size.toUInt64
      b ++ bs
  | .arr xs => Id.run do
      let mut b := pushCborHead buf 4 xs.size.toUInt64
      for x in xs do
        b := encCborInto b x
      b

public meta def encCbor (v : CborVal) : ByteArray :=
  encCborInto ByteArray.empty v

end Lemmarium.Crypto
