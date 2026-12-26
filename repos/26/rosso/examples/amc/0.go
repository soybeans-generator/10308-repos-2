package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/amc"
   "errors"
   "log"
   "os"
)

var configs = []config{
   {Widevine: "!"},
   {Email: "!"},
   {Password: "!"},
   {Movie: "!"},
   {Dash: "!"},
   {Do: "email password"},
   {Do: "movie"},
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
   Movie    string
   Dash     string
   Do       string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("amc write")
      log.Print("amc read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("amc.txt", configs)
   }
   err := maya.ConfigRead("amc.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "email password":
      return c.do_email_password()
   case "movie":
      return c.do_movie()
   case "dash":
      return c.do_dash()
   }
   return nil
}

func (c *config) do_email_password() error {
   auth_data, err := amc.Login(c.Email, c.Password)
   if err != nil {
      return err
   }
   return maya.CacheWrite(auth_data)
}
