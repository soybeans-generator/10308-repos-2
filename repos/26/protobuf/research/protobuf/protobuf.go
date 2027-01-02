// Package protobuf implements only the subset used by Widevine:
// uint64 varints, []byte, nested structs, and repeated bytes/structs.
//
// Fields use `protobuf:"N"` and are encoded in declaration order, so declare
// them in field-number order. Nil slices are omitted. Unknown fields are skipped.
package protobuf

import (
   "errors"
   "fmt"
   "reflect"
   "strconv"
)

func Marshal(v any) ([]byte, error) {
   rv := reflect.ValueOf(v)
   if rv.Kind() == reflect.Pointer {
      if rv.IsNil() {
         return nil, errors.New("protobuf: nil pointer")
      }
      rv = rv.Elem()
   }
   if rv.Kind() != reflect.Struct {
      return nil, errors.New("protobuf: Marshal needs a struct")
   }
   return encodeStruct(rv)
}

func Unmarshal(data []byte, v any) error {
   rv := reflect.ValueOf(v)
   if rv.Kind() != reflect.Pointer || rv.IsNil() {
      return errors.New("protobuf: Unmarshal needs a pointer to a struct")
   }
   rv = rv.Elem()
   if rv.Kind() != reflect.Struct {
      return errors.New("protobuf: Unmarshal needs a pointer to a struct")
   }
   rv.Set(reflect.Zero(rv.Type()))
   return decodeStruct(data, rv)
}

func appendBytes(out *[]byte, number int, b []byte) {
   *out = appendVarint(*out, uint64(number)<<3|2)
   *out = appendVarint(*out, uint64(len(b)))
   *out = append(*out, b...)
}

func appendVarint(b []byte, x uint64) []byte {
   for x >= 0x80 {
      b = append(b, byte(x)|0x80)
      x >>= 7
   }
   return append(b, byte(x))
}

func consumeVarint(data []byte) (uint64, int, error) {
   var x uint64
   for i := range 10 {
      if i >= len(data) {
         return 0, 0, errors.New("protobuf: truncated varint")
      }
      b := data[i]
      if i == 9 && b > 1 {
         return 0, 0, errors.New("protobuf: varint overflow")
      }
      x |= uint64(b&0x7f) << (7 * i)
      if b < 0x80 {
         return x, i + 1, nil
      }
   }
   return 0, 0, errors.New("protobuf: varint overflow")
}

func decodeBytes(v reflect.Value, payload []byte) error {
   switch v.Kind() {
   case reflect.Struct:
      return decodeStruct(payload, v)

   case reflect.Slice:
      if v.Type().Elem().Kind() == reflect.Uint8 {
         b := make([]byte, len(payload))
         copy(b, payload)
         v.SetBytes(b)
         return nil
      }
      elem := reflect.New(v.Type().Elem()).Elem()
      if err := decodeBytes(elem, payload); err != nil {
         return err
      }
      v.Set(reflect.Append(v, elem))
      return nil

   default:
      return fmt.Errorf("wire type 2 cannot decode into %s", v.Type())
   }
}

func decodeStruct(data []byte, rv reflect.Value) error {
   fields, err := fieldsOf(rv.Type())
   if err != nil {
      return err
   }
   byNumber := make(map[int]int, len(fields))
   for _, f := range fields {
      byNumber[f.number] = f.index
   }

   for len(data) > 0 {
      key, n, err := consumeVarint(data)
      if err != nil {
         return err
      }
      data = data[n:]

      number := int(key >> 3)
      wire := int(key & 7)
      if number == 0 {
         return errors.New("protobuf: field number 0")
      }

      index, ok := byNumber[number]
      if !ok {
         data, err = skipField(data, wire)
         if err != nil {
            return err
         }
         continue
      }
      fv := rv.Field(index)

      switch wire {
      case 0:
         x, n, err := consumeVarint(data)
         if err != nil {
            return err
         }
         data = data[n:]
         if fv.Kind() != reflect.Uint64 {
            return fmt.Errorf("protobuf: field %d is not uint64", number)
         }
         fv.SetUint(x)

      case 2:
         length, n, err := consumeVarint(data)
         if err != nil {
            return err
         }
         data = data[n:]
         if length > uint64(len(data)) {
            return errors.New("protobuf: truncated bytes")
         }
         payload := data[:int(length)]
         data = data[int(length):]
         if err := decodeBytes(fv, payload); err != nil {
            return fmt.Errorf("protobuf: field %d: %w", number, err)
         }

      default:
         return fmt.Errorf(
            "protobuf: field %d: unsupported wire type %d", number, wire,
         )
      }
   }
   return nil
}

func encodeField(v reflect.Value, number int, out *[]byte) error {
   switch v.Kind() {
   case reflect.Uint64:
      *out = appendVarint(*out, uint64(number)<<3)
      *out = appendVarint(*out, v.Uint())

   case reflect.Struct:
      b, err := encodeStruct(v)
      if err != nil {
         return err
      }
      appendBytes(out, number, b)

   case reflect.Slice:
      if v.IsNil() {
         return nil
      }
      if v.Type().Elem().Kind() == reflect.Uint8 {
         appendBytes(out, number, v.Bytes())
         return nil
      }
      for i := 0; i < v.Len(); i++ {
         if err := encodeField(v.Index(i), number, out); err != nil {
            return err
         }
      }

   default:
      return fmt.Errorf("unsupported type %s", v.Type())
   }
   return nil
}

func encodeStruct(rv reflect.Value) ([]byte, error) {
   fields, err := fieldsOf(rv.Type())
   if err != nil {
      return nil, err
   }
   var out []byte
   for _, f := range fields {
      if err := encodeField(rv.Field(f.index), f.number, &out); err != nil {
         return nil, fmt.Errorf(
            "protobuf: %s field %d: %w", rv.Type(), f.number, err,
         )
      }
   }
   return out, nil
}

func skipField(data []byte, wire int) ([]byte, error) {
   switch wire {
   case 0:
      _, n, err := consumeVarint(data)
      if err != nil {
         return nil, err
      }
      return data[n:], nil

   case 1:
      if len(data) < 8 {
         return nil, errors.New("protobuf: truncated fixed64")
      }
      return data[8:], nil

   case 2:
      length, n, err := consumeVarint(data)
      if err != nil {
         return nil, err
      }
      if length > uint64(len(data)-n) {
         return nil, errors.New("protobuf: truncated bytes")
      }
      return data[n+int(length):], nil

   case 5:
      if len(data) < 4 {
         return nil, errors.New("protobuf: truncated fixed32")
      }
      return data[4:], nil

   default:
      return nil, fmt.Errorf("protobuf: unsupported wire type %d", wire)
   }
}

type field struct {
   index, number int
}

func fieldsOf(t reflect.Type) ([]field, error) {
   fields := make([]field, 0, t.NumField())
   for i := 0; i < t.NumField(); i++ {
      sf := t.Field(i)
      if sf.PkgPath != "" {
         continue
      }
      tag, ok := sf.Tag.Lookup("protobuf")
      if !ok || tag == "" || tag == "-" {
         continue
      }
      number, err := strconv.Atoi(tag)
      if err != nil || number <= 0 {
         return nil, fmt.Errorf(
            "protobuf: %s.%s bad tag %q", t, sf.Name, tag,
         )
      }
      fields = append(fields, field{i, number})
   }
   return fields, nil
}
