package main

import (
   "41.neocities.org/playReady"
   "flag"
   "fmt"
   "log"
   "net/url"
   "os"
)

func do() error {
   certificate := flag.String("c", "", "certificate")
   key := flag.String("k", "", "key")
   flag.Parse()
   if *certificate != "" {
      if *key != "" {
         return do_certificate_key(*certificate, *key)
      }
      return do_certificate(*certificate)
   }
   flag.Usage()
   return nil
}

func do_certificate(certificate string) error {
   data, err := os.ReadFile(certificate)
   if err != nil {
      return err
   }
   chain, err := playReady.ParseChain(data)
   if err != nil {
      return err
   }
   cert := chain.Certificates[0]
   if cert.ManufacturerInfo == nil {
      cert = chain.Certificates[1]
   }
   model_number := cert.ManufacturerInfo.ManufacturerStrings.ModelNumber.String()

   dir := fmt.Sprintf("SL%v %v %v",
      cert.BasicInfo.SecurityLevel,
      cert.ManufacturerInfo.ManufacturerStrings.ManufacturerName,
      url.QueryEscape(model_number),
   )
   fmt.Printf("%q\n", dir)
   return os.Mkdir(dir, 0o755)
}

func do_certificate_key(certificate, key string) error {
   data, err := os.ReadFile(certificate)
   if err != nil {
      return err
   }
   chain, err := playReady.ParseChain(data)
   if err != nil {
      return err
   }
   data, err = os.ReadFile(key)
   if err != nil {
      return err
   }
   modelKey, err := playReady.ParseRawPrivateKey(data)
   if err != nil {
      return err
   }
   signingKey, err := playReady.GenerateKey()
   if err != nil {
      return err
   }
   encryptKey, err := playReady.GenerateKey()
   if err != nil {
      return err
   }
   err = chain.GenerateLeaf(modelKey, signingKey, encryptKey)
   if err != nil {
      return err
   }
   err = write_file("bdevcert.dat", chain.Bytes())
   if err != nil {
      return err
   }
   data, err = playReady.PrivateKeyBytes(encryptKey)
   if err != nil {
      return err
   }
   err = write_file("zprivencr.dat", data)
   if err != nil {
      return err
   }
   data, err = playReady.PrivateKeyBytes(signingKey)
   if err != nil {
      return err
   }
   return write_file("zprivsig.dat", data)
}

func main() {
   log.SetFlags(log.Ltime)
   err := do()
   if err != nil {
      log.Print(err)
   }
}

func write_file(name string, data []byte) error {
   log.Println("WriteFile", name)
   return os.WriteFile(name, data, os.ModePerm)
}
