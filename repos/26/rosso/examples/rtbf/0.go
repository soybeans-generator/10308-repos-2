package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/rtbf"
   "log"
   "os"
)

var configs = []config{
   {Widevine: "!"},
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
   Widevine string
   Email    string
   Password string
   Address  string
   Dash     string
   Do       string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("rtbf write")
      log.Print("rtbf read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("rtbf.txt", configs)
   }
   err := maya.ConfigRead("rtbf.txt", c)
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

func (c *config) do_email_password() error {
   account, err := rtbf.FetchAccount(c.Email, c.Password)
   if err != nil {
      return err
   }
   return maya.CacheWrite(account)
}
