package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/draken"
   "log"
   "os"
   "path"
)

var configs = []config{
   {Address: "!"},
   {Dash: "!"},
   {Email: "!"},
   {Password: "!"},
   {Widevine: "!"},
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
   Address  string
   Dash     string
   Email    string
   Password string
   Widevine string
   Do       string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("draken write")
      log.Print("draken read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("draken.txt", configs)
   }
   err := maya.ConfigRead("draken.txt", c)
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
   login, err := draken.FetchLogin(c.Email, c.Password)
   if err != nil {
      return err
   }
   return maya.CacheWrite(login)
}
