// Package protobuf is a schema-less Protocol Buffer decoder.
//
// Decode turns wire bytes into a flat list of field occurrences; Values returns
// every occurrence of a given field number, First returns just the first.
// Encode is the inverse of Decode. NewVarint, NewBytes and NewMessage build
// values by hand; NewMessage takes child values, so messages nest to any depth.
//
// A Value is either a leaf or a container:
//
//   WireVarint, WireI64 -> Uint
//   WireI32             -> Uint (zero-extended; use uint32(v.Uint))
//   WireBytes           -> Bytes (decoded) or Children (constructed)
//
// Construction never fails; Encode validates the whole tree. The package
// depends only on the standard library.
package protobuf // protobuf.go

import (
   "encoding/binary"
   "fmt"
   "math"
)

// maxNestingDepth bounds how deeply constructed messages may nest in Encode.
const maxNestingDepth = 10000

// Message is a payload: an ordered list of fields.
type Message []*Value

// Decode parses wire-format bytes. Field order and duplicates are preserved.
func Decode(b []byte) (Message, error) {
   orig := b
   m := make(Message, 0, 8)

   for len(b) > 0 {
      offset := len(orig) - len(b)

      v, n, err := consume(b)
      if err != nil {
         return nil, fmt.Errorf("protobuf: offset %d: %w", offset, err)
      }
      b = b[n:]
      m = append(m, v)
   }
   return m, nil
}

// Encode writes m in wire format, the inverse of Decode: decoding the result
// yields an equivalent Message. Fields are emitted in slice order and children
// are encoded recursively.
//
// Encode first validates the tree while measuring each constructed value's
// encoded payload, then writes every field into one buffer in a single pass.
func (m Message) Encode() ([]byte, error) {
   sizes := make(map[*Value]uint64)
   total, err := m.sizeEncoded(make(map[*Value]struct{}), sizes, 0)
   if err != nil {
      return nil, err
   }
   if total > uint64(math.MaxInt) {
      return nil, fmt.Errorf("protobuf: encoded message is too large")
   }
   return m.appendEncoded(make([]byte, 0, int(total)), sizes), nil
}

func (m Message) First(field int) (*Value, bool) {
   for _, v := range m {
      if v != nil && v.Field == field {
         return v, true
      }
   }
   return nil, false
}

func (m Message) Values(field int) []*Value {
   var out []*Value
   for _, v := range m {
      if v != nil && v.Field == field {
         out = append(out, v)
      }
   }
   return out
}

// appendEncoded appends the already-validated m to out. sizes holds the payload
// size of every constructed value, computed by sizeEncoded.
func (m Message) appendEncoded(out []byte, sizes map[*Value]uint64) []byte {
   for _, v := range m {
      out = appendTag(out, v.Field, v.Type)
      switch v.Type {
      case WireVarint:
         out = appendVarint(out, v.Uint)
      case WireI64:
         out = binary.LittleEndian.AppendUint64(out, v.Uint)
      case WireI32:
         out = binary.LittleEndian.AppendUint32(out, uint32(v.Uint))
      case WireBytes:
         if v.Children != nil {
            out = appendVarint(out, sizes[v])
            out = v.Children.appendEncoded(out, sizes)
         } else {
            out = appendVarint(out, uint64(len(v.Bytes)))
            out = append(out, v.Bytes...)
         }
      }
   }
   return out
}

// sizeEncoded validates m and returns its encoded length, recording the encoded
// payload size of each constructed value in sizes.
func (m Message) sizeEncoded(path map[*Value]struct{}, sizes map[*Value]uint64, depth int) (uint64, error) {
   var total uint64
   for i, v := range m {
      if v == nil {
         return 0, fmt.Errorf("protobuf: index %d: nil value", i)
      }
      if v.Field < 1 || v.Field > maxFieldNumber {
         return 0, fmt.Errorf("protobuf: index %d: invalid field number %d", i, v.Field)
      }
      if v.Children != nil && v.Type != WireBytes {
         return 0, fmt.Errorf("protobuf: field %d: children require wire type %d", v.Field, WireBytes)
      }

      n := uint64(sizeVarint(uint64(v.Field)<<3 | uint64(v.Type)))
      switch v.Type {
      case WireVarint:
         n += uint64(sizeVarint(v.Uint))
      case WireI64:
         n += 8
      case WireI32:
         n += 4
      case WireBytes:
         payload := uint64(len(v.Bytes))
         if v.Children != nil {
            if _, ok := path[v]; ok {
               return 0, fmt.Errorf("protobuf: field %d: cycle in child messages", v.Field)
            }
            if depth >= maxNestingDepth {
               return 0, fmt.Errorf("protobuf: field %d: nesting depth exceeds %d", v.Field, maxNestingDepth)
            }
            path[v] = struct{}{}
            p, err := v.Children.sizeEncoded(path, sizes, depth+1)
            delete(path, v)
            if err != nil {
               return 0, fmt.Errorf("protobuf: field %d: %w", v.Field, err)
            }
            sizes[v] = p
            payload = p
         }
         n += uint64(sizeVarint(payload)) + payload
      default:
         return 0, fmt.Errorf("protobuf: field %d: unsupported wire type %d", v.Field, v.Type)
      }
      total += n
   }
   return total, nil
}

// Value is one field: a leaf payload or a container of child values.
type Value struct {
   Field    int      // field number
   Type     WireType // wire type
   Uint     uint64   // numeric payload; WireI32 uses the low 32 bits
   Bytes    []byte   // payload of a decoded value; aliases the source buffer
   Children Message  // payload of a constructed value; takes precedence over Bytes
}

// NewBytes returns a length-delimited value for the given field. The slice is
// not copied, so it must stay valid until the value is encoded.
func NewBytes(field int, b []byte) *Value {
   return &Value{Field: field, Type: WireBytes, Bytes: b}
}

// NewMessage returns a length-delimited value for the given field holding the
// given children as an embedded message. Children are encoded by Encode, so
// this cannot fail and calls nest freely.
func NewMessage(field int, children ...*Value) *Value {
   return &Value{Field: field, Type: WireBytes, Children: children}
}

// NewVarint returns a varint value for the given field.
func NewVarint(field int, n uint64) *Value {
   return &Value{Field: field, Type: WireVarint, Uint: n}
}

// Message returns the value's payload as an embedded message: the children of a
// constructed value, or the decoded payload of a length-delimited one.
func (v *Value) Message() (Message, error) {
   if v == nil {
      return nil, fmt.Errorf("protobuf: nil value")
   }
   if v.Type != WireBytes {
      return nil, fmt.Errorf("protobuf: field %d: wire type %d is not an embedded message", v.Field, v.Type)
   }
   if v.Children != nil {
      return v.Children, nil
   }
   return Decode(v.Bytes)
}
