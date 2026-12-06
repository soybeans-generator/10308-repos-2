package sofia // encryption.go

import (
   "crypto/aes"
   "crypto/cipher"
   "errors"
   "fmt"
)

// Decrypt decrypts one sample in place. sample.IV must hold the effective
// IV, which processFragment guarantees by substituting the constant IV from
// 'tenc' when 'senc' carries none.
func Decrypt(data []byte, sample *SencSample, block cipher.Block, enc *TrackEncryption) error {
   if sample == nil {
      return nil
   }
   if block == nil {
      return errors.New("no cipher block: the track's key was never fetched")
   }
   if len(sample.IV) == 0 {
      return errors.New("sample has no IV")
   }

   scheme := [4]byte{'c', 'e', 'n', 'c'}
   if enc != nil && enc.Scheme != ([4]byte{}) {
      scheme = enc.Scheme
   }
   switch string(scheme[:]) {
   case "cenc":
      return decryptCTR(data, sample, block)
   case "cbcs":
      return decryptCBC(data, sample, block, enc)
   }
   return fmt.Errorf("unsupported encryption scheme %q", scheme[:])
}

// ExtractPsshData takes a byte slice that may be raw protobuf, a single PSSH box,
// or nested PSSH boxes, and returns the innermost data payload.
func ExtractPsshData(data []byte) ([]byte, error) {
   for len(data) >= 8 && string(data[4:8]) == "pssh" {
      box, err := DecodePsshBox(data)
      if err != nil {
         return nil, err
      }
      data = box.Data
   }
   return data, nil
}

// decryptCBC implements 'cbcs': each subsample is its own AES-CBC chain
// restarted from the sample IV, only crypt out of every crypt+skip 16-byte
// blocks are decrypted, skipped blocks neither change nor feed the chain,
// and a trailing partial block stays clear (ISO/IEC 23001-7 §9.5.1,
// §9.5.2.5, §9.6).
func decryptCBC(data []byte, sample *SencSample, block cipher.Block, enc *TrackEncryption) error {
   if len(sample.IV) != aes.BlockSize {
      return fmt.Errorf("'cbcs' needs a 16-byte IV, have %d bytes", len(sample.IV))
   }
   crypt, skip := 0, 0
   if enc != nil {
      crypt, skip = enc.CryptByteBlock, enc.SkipByteBlock
   }
   pattern := crypt + skip

   ranges, err := protectedRanges(sample, len(data))
   if err != nil {
      return err
   }
   var chain [aes.BlockSize]byte
   for _, r := range ranges {
      copy(chain[:], sample.IV)
      buf := data[r[0]:r[1]]
      for i := 0; i < len(buf)/aes.BlockSize; i++ {
         if pattern > 0 && i%pattern >= crypt {
            continue
         }
         off := i * aes.BlockSize
         var ciphertext [aes.BlockSize]byte
         copy(ciphertext[:], buf[off:off+aes.BlockSize])
         block.Decrypt(buf[off:off+aes.BlockSize], buf[off:off+aes.BlockSize])
         for j := range chain {
            buf[off+j] ^= chain[j]
         }
         chain = ciphertext
      }
   }
   return nil
}

// decryptCTR implements 'cenc': AES-CTR over the protected ranges, with the
// counter continuing across subsample boundaries.
func decryptCTR(data []byte, sample *SencSample, block cipher.Block) error {
   iv := sample.IV
   switch len(iv) {
   case 8:
      // An 8-byte IV is the first half of a 16-byte counter block, the rest
      // zero.
      padded := make([]byte, aes.BlockSize)
      copy(padded, iv)
      iv = padded
   case aes.BlockSize:
   default:
      return fmt.Errorf("'cenc' needs an 8- or 16-byte IV, have %d bytes", len(iv))
   }

   ranges, err := protectedRanges(sample, len(data))
   if err != nil {
      return err
   }
   stream := cipher.NewCTR(block, iv)
   for _, r := range ranges {
      buf := data[r[0]:r[1]]
      stream.XORKeyStream(buf, buf)
   }
   return nil
}

// protectedRanges returns the [start,end) byte ranges carrying protected
// data. No subsamples means the whole sample is protected.
func protectedRanges(sample *SencSample, size int) ([][2]int, error) {
   if len(sample.Subsamples) == 0 {
      return [][2]int{{0, size}}, nil
   }
   ranges := make([][2]int, 0, len(sample.Subsamples))
   offset := 0
   for _, subsample := range sample.Subsamples {
      offset += int(subsample.BytesOfClearData)
      end := offset + int(subsample.BytesOfProtectedData)
      if end > size {
         return nil, errors.New("senc subsamples exceed sample size")
      }
      ranges = append(ranges, [2]int{offset, end})
      offset = end
   }
   return ranges, nil
}

// --- PSSH ---
type PsshBox struct {
   Header   *BoxHeader
   Version  byte
   Flags    [3]byte
   SystemID [16]byte
   KIDs     [][16]byte
   Data     []byte
}

func DecodePsshBox(data []byte) (*PsshBox, error) {
   b := &PsshBox{}
   var err error
   if b.Header, err = DecodeBoxHeader(data); err != nil {
      return nil, err
   }

   if len(data) < 28 { // 8 byte header + 4 byte version/flags + 16 byte systemID
      return nil, errors.New("pssh too short")
   }

   p := parser{data: data, offset: 8}
   versionAndFlags := p.Bytes(4)
   b.Version = versionAndFlags[0]
   copy(b.Flags[:], versionAndFlags[1:])
   copy(b.SystemID[:], p.Bytes(16))

   if b.Version > 0 {
      if len(data) < p.offset+4 {
         return nil, errors.New("pssh too short for KID count")
      }
      kidCount := p.Uint32()
      if len(data) < p.offset+int(kidCount*16) {
         return nil, errors.New("pssh too short for KIDs")
      }
      b.KIDs = make([][16]byte, kidCount)
      for i := 0; i < int(kidCount); i++ {
         copy(b.KIDs[i][:], p.Bytes(16))
      }
   }

   if len(data) < p.offset+4 {
      return nil, errors.New("pssh too short for data size")
   }
   dataSize := p.Uint32()
   if len(data) < p.offset+int(dataSize) {
      return nil, errors.New("pssh size mismatch")
   }
   b.Data = p.Bytes(int(dataSize))
   return b, nil
}

// --- SCHM ---
// SchmBox is the SchemeTypeBox ('schm'), ISO/IEC 23001-7 §8.1. It names the
// protection scheme the track's sample entries use; 'tenc' alone does not
// say whether the protected bytes are AES-CTR or AES-CBC.
type SchmBox struct {
   Header        *BoxHeader
   Version       byte
   Flags         [3]byte
   SchemeType    [4]byte // 'cenc' or 'cbcs'
   SchemeVersion uint32
   SchemeURI     []byte // NUL-terminated when present
}

func DecodeSchmBox(data []byte) (*SchmBox, error) {
   b := &SchmBox{}
   var err error
   if b.Header, err = DecodeBoxHeader(data); err != nil {
      return nil, err
   }
   if len(data) < 20 { // 8 header + 4 version/flags + 4 type + 4 version
      return nil, errors.New("schm box too short")
   }
   p := parser{data: data, offset: 8}
   versionAndFlags := p.Bytes(4)
   b.Version = versionAndFlags[0]
   copy(b.Flags[:], versionAndFlags[1:])
   copy(b.SchemeType[:], p.Bytes(4))
   b.SchemeVersion = p.Uint32()
   if end := boxEnd(data, b.Header); end > p.offset {
      b.SchemeURI = data[p.offset:end]
   }
   return b, nil
}

func (b *SchmBox) Encode() []byte {
   body := make([]byte, 12+len(b.SchemeURI))
   w := writer{buf: body}
   w.PutByte(b.Version)
   w.PutBytes(b.Flags[:])
   w.PutBytes(b.SchemeType[:])
   w.PutUint32(b.SchemeVersion)
   w.PutBytes(b.SchemeURI)
   return encodeBox(b.Header, body, nil)
}

// --- TENC ---
// TencBox is the TrackEncryptionBox ('tenc'), ISO/IEC 23001-7 §8.2.2.
// A version 1 box differs from version 0 only in the second byte of the
// body: two reserved bytes become default_crypt_byte_block and
// default_skip_byte_block. The KID and constant IV follow it either way,
// so a version 1 box must be parsed to the end — 'cbcs' tracks are always
// version 1 and keep everything there.
type TencBox struct {
   Header                 *BoxHeader
   Version                byte
   Flags                  uint32
   CryptByteBlock         byte // version 1 only
   SkipByteBlock          byte // version 1 only
   DefaultIsProtected     byte
   DefaultPerSampleIVSize byte
   DefaultKID             [16]byte
   DefaultConstantIV      []byte // when isProtected=1 and per-sample IV size=0
}

func DecodeTencBox(data []byte) (*TencBox, error) {
   b := &TencBox{}
   var err error
   if b.Header, err = DecodeBoxHeader(data); err != nil {
      return nil, err
   }

   p := parser{data: data, offset: 8}
   if len(data) < p.offset+4 {
      return nil, errors.New("tenc box too short for version/flags")
   }
   versionAndFlags := p.Uint32()
   b.Version = byte(versionAndFlags >> 24)
   b.Flags = versionAndFlags & 0x00FFFFFF
   if b.Version > 1 {
      return nil, fmt.Errorf("unsupported tenc version %d", b.Version)
   }

   // v0 body: reserved(1) + reserved(1) + isProtected(1) + ivSize(1) + KID(16).
   // v1 body: reserved(1) + crypt/skip(1) + isProtected(1) + ivSize(1) + KID(16).
   if len(data) < p.offset+20 {
      return nil, errors.New("tenc box too short for required fields")
   }
   _ = p.Byte() // reserved
   if b.Version == 1 {
      pattern := p.Byte()
      b.CryptByteBlock = pattern >> 4
      b.SkipByteBlock = pattern & 0x0F
   } else {
      _ = p.Byte() // reserved
   }
   b.DefaultIsProtected = p.Byte()
   b.DefaultPerSampleIVSize = p.Byte()
   copy(b.DefaultKID[:], p.Bytes(16))

   if b.DefaultIsProtected == 1 && b.DefaultPerSampleIVSize == 0 && p.offset < boxEnd(data, b.Header) {
      size := int(p.Byte())
      if len(data) < p.offset+size {
         return nil, errors.New("tenc box truncated, not enough data for constant IV")
      }
      b.DefaultConstantIV = p.Bytes(size)
   }
   return b, nil
}

func (b *TencBox) Encode() []byte {
   body := make([]byte, 24) // ver/flags(4) + reserved(1) + pattern(1) + isProtected(1) + ivSize(1) + KID(16)
   w := writer{buf: body}
   w.PutUint32(uint32(b.Version)<<24 | (b.Flags & 0x00FFFFFF))
   w.PutByte(0) // reserved
   if b.Version == 1 {
      w.PutByte(b.CryptByteBlock<<4 | (b.SkipByteBlock & 0x0F))
   } else {
      w.PutByte(0) // reserved
   }
   w.PutByte(b.DefaultIsProtected)
   w.PutByte(b.DefaultPerSampleIVSize)
   w.PutBytes(b.DefaultKID[:])
   if b.DefaultIsProtected == 1 && b.DefaultPerSampleIVSize == 0 {
      body = append(body, byte(len(b.DefaultConstantIV)))
      body = append(body, b.DefaultConstantIV...)
   }
   return encodeBox(b.Header, body, nil)
}

// TrackEncryption is a track's decryption configuration: the scheme from
// 'schm' and the defaults from 'tenc'. The fragment decoders need it to
// know how wide the per-sample IVs in 'senc' are, and the caller needs it
// to pick a key.
type TrackEncryption struct {
   Scheme          [4]byte // 'cenc' or 'cbcs'
   PerSampleIVSize int     // 0 means every sample uses ConstantIV
   CryptByteBlock  int     // 0 means no pattern encryption
   SkipByteBlock   int
   DefaultKID      [16]byte
   ConstantIV      []byte // from 'tenc'; nil unless PerSampleIVSize is 0
}

// TrackEncryption reports how the first track's samples are protected,
// following trak > mdia > minf > stbl > stsd > encv|enca > sinf, then
// reading 'schm' and 'schi' > 'tenc'. It returns false only when no sample
// entry declares a 'tenc' with default_isProtected = 1, i.e. when the
// samples really are in the clear.
//
// An all-zero DefaultKID is reported as-is: a track can be encrypted with a
// key the moov does not name, and that is a missing key, not a clear track.
func (b *MoovBox) TrackEncryption() (*TrackEncryption, bool) {
   if len(b.Trak) == 0 {
      return nil, false
   }
   trak := b.Trak[0]
   if trak.Mdia == nil || trak.Mdia.Minf == nil ||
      trak.Mdia.Minf.Stbl == nil || trak.Mdia.Minf.Stbl.Stsd == nil {
      return nil, false
   }
   for _, enc := range trak.Mdia.Minf.Stbl.Stsd.EncChildren {
      if enc.Sinf == nil || enc.Sinf.Schi == nil || enc.Sinf.Schi.Tenc == nil {
         continue
      }
      tenc := enc.Sinf.Schi.Tenc
      if tenc.DefaultIsProtected != 1 {
         continue
      }
      te := &TrackEncryption{
         PerSampleIVSize: int(tenc.DefaultPerSampleIVSize),
         CryptByteBlock:  int(tenc.CryptByteBlock),
         SkipByteBlock:   int(tenc.SkipByteBlock),
         DefaultKID:      tenc.DefaultKID,
         ConstantIV:      tenc.DefaultConstantIV,
         Scheme:          [4]byte{'c', 'e', 'n', 'c'}, // no 'schm' means legacy cenc
      }
      if enc.Sinf.Schm != nil {
         te.Scheme = enc.Sinf.Schm.SchemeType
      }
      return te, true
   }
   return nil, false
}
