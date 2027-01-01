package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/hulu"
   "log"
   "os"
)

var configs = []config{
   {PlayReady: "!"},
   {Email: "!"},
   {Password: "!"},
   {Address: "!"},
   {Dash: "!"},
   {Do: "email password"},
   {Do: "address"},
   {Do: "dash"},
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   PlayReady string
   Email     string
   Password  string
   Address   string
   Dash      string
   Do        string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("hulu write")
      log.Print("hulu read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("hulu.txt", configs)
   }
   err := maya.ConfigRead("hulu.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {

   case "email password":
      return c.do_email_password()
   case "address":
      return c.do_address()
   case "dash":
      return c.do_dash()
   }
   return nil
}
