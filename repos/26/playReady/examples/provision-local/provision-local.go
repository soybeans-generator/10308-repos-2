package main

import (
   "41.neocities.org/playReady"
   "flag"
   "fmt"
   "log"
   "net/url"
   "os"
)

func main() {
   log.SetFlags(log.Ltime)
   err := new(client).do()
   if err != nil {
      log.Print(err)
   }
}

func write_file(name string, data []byte) error {
   log.Println("WriteFile", name)
   return os.WriteFile(name, data, os.ModePerm)
}

type client struct {
   certificate string
   key         string
}

func (c *client) do() error {
   flag.StringVar(&c.certificate, "c", "", "certificate")
   flag.StringVar(&c.key, "k", "", "key")
   flag.Parse()
   if c.certificate != "" {
      if c.key != "" {
         return c.do_certificate_key()
      }
      return c.do_certificate()
   }
   flag.Usage()
   return nil
}

func (c *client) do_certificate() error {
   data, err := os.ReadFile(c.certificate)
   if err != nil {
      return err
   }
   chain, err := playReady.ParseChain(data)
   if err != nil {
      return err
   }
   certificate := chain.Certificates[0]
   model_number := certificate.ManufacturerInfo.ManufacturerStrings.ModelNumber.String()

   dir := fmt.Sprintf("SL%v %v %v",
      certificate.BasicInfo.SecurityLevel,
      certificate.ManufacturerInfo.ManufacturerStrings.ManufacturerName,
      url.QueryEscape(model_number),
   )
   fmt.Printf("%q\n", dir)
   return os.Mkdir(dir, 0o755)
}

func (c *client) do_certificate_key() error {
   data, err := os.ReadFile(c.certificate)
   if err != nil {
      return err
   }
   certificate, err := playReady.ParseChain(data)
   if err != nil {
      return err
   }
   data, err = os.ReadFile(c.key)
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
   err = certificate.GenerateLeaf(modelKey, signingKey, encryptKey)
   if err != nil {
      return err
   }
   err = write_file("bdevcert.dat", certificate.Bytes())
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
