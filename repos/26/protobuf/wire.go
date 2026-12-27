package protobuf // wire.go

import (
   "encoding/binary"
   "fmt"
)

// maxFieldNumber is the largest legal protobuf field number, 2^29-1.
const maxFieldNumber = 1<<29 - 1

// appendTag writes a field tag.
func appendTag(b []byte, field int, wireType WireType) []byte {
   return appendVarint(b, uint64(field)<<3|uint64(wireType))
}

// appendVarint writes x in base-128 form.
func appendVarint(b []byte, x uint64) []byte {
   for x >= 0x80 {
      b = append(b, byte(x)|0x80)
      x >>= 7
   }
   return append(b, byte(x))
}

// consumeVarint decodes a base-128 varint and reports its encoded length.
func consumeVarint(b []byte) (uint64, int, error) {
   var x uint64

   for i, c := range b {
      if i == 9 && c > 1 {
         return 0, 0, fmt.Errorf("varint overflows 64 bits")
      }
      x |= uint64(c&0x7f) << (7 * i)
      if c < 0x80 {
         return x, i + 1, nil
      }
   }

   return 0, 0, fmt.Errorf("unexpected end of buffer")
}

// sizeVarint reports the number of bytes appendVarint writes for x.
func sizeVarint(x uint64) int {
   n := 1
   for x >= 0x80 {
      x >>= 7
      n++
   }
   return n
}

// consume decodes one field from the front of b and reports how many bytes it
// occupied, tag included.
func consume(b []byte) (*Value, int, error) {
   field, wireType, tagLen, err := consumeTag(b)
   if err != nil {
      return nil, 0, err
   }

   rest := b[tagLen:]
   v := &Value{Field: field, Type: wireType}
   total := tagLen

   switch wireType {
   case WireVarint:
      x, n, err := consumeVarint(rest)
      if err != nil {
         return nil, 0, fmt.Errorf("field %d: %w", field, err)
      }
      v.Uint, total = x, total+n

   case WireI64:
      if len(rest) < 8 {
         return nil, 0, fmt.Errorf("field %d: unexpected end of buffer", field)
      }
      v.Uint, total = binary.LittleEndian.Uint64(rest), total+8

   case WireI32:
      if len(rest) < 4 {
         return nil, 0, fmt.Errorf("field %d: unexpected end of buffer", field)
      }
      v.Uint, total = uint64(binary.LittleEndian.Uint32(rest)), total+4

   case WireBytes:
      length, n, err := consumeVarint(rest)
      if err != nil {
         return nil, 0, fmt.Errorf("field %d: length: %w", field, err)
      }
      if length > uint64(len(rest)-n) {
         return nil, 0, fmt.Errorf("field %d: length %d exceeds %d remaining bytes", field, length, len(rest)-n)
      }
      v.Bytes = rest[n : n+int(length)]
      total += n + int(length)
   }

   return v, total, nil
}

// WireType is the encoding of a field's payload on the wire.
type WireType uint8

const (
   WireVarint WireType = 0 // base-128 varint
   WireI64    WireType = 1 // 8 bytes, little-endian
   WireBytes  WireType = 2 // varint length, then that many bytes
   WireI32    WireType = 5 // 4 bytes, little-endian
)

// consumeTag decodes a field tag.
func consumeTag(b []byte) (int, WireType, int, error) {
   x, n, err := consumeVarint(b)
   if err != nil {
      return 0, 0, 0, fmt.Errorf("tag: %w", err)
   }

   field := x >> 3
   if field < 1 || field > maxFieldNumber {
      return 0, 0, 0, fmt.Errorf("tag: invalid field number %d", field)
   }

   wireType := WireType(x & 7)
   switch wireType {
   case WireVarint, WireI64, WireBytes, WireI32:
   default:
      return 0, 0, 0, fmt.Errorf("tag: unsupported wire type %d", wireType)
   }

   return int(field), wireType, n, nil
}
