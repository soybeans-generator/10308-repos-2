package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/stan"
   "fmt"
   "log"
   "os"
)

var configs = []config{
   {Dash: "!"},
   {Do: "activation"},
   {Do: "dash"},
   {Do: "program"},
   {Do: "token"},
   {PlayReady: "!"},
   {Program: 1},
   {Quality: "high"},
   {Quality: "ultra"},
   {ColorSpace: "hdr10"},
}

func do_activation() error {
   code, err := stan.FetchActivationCode()
   if err != nil {
      return err
   }
   fmt.Println(code)
   return maya.CacheWrite(code)
}

func do_token() error {
   var code stan.ActivationCode
   err := maya.CacheRead(&code)
   if err != nil {
      return err
   }
   token, err := code.FetchToken()
   if err != nil {
      return err
   }
   return maya.CacheWrite(token)
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   Dash       string
   Do         string
   PlayReady  string
   Program    int64
   Quality    string
   ColorSpace string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("stan write")
      log.Print("stan read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("stan.txt", configs)
   }
   err := maya.ConfigRead("stan.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "activation":
      return do_activation()
   case "token":
      return do_token()

   case "program":
      return c.do_program()
   case "dash":
      return c.do_dash()
   }
   return nil
}
