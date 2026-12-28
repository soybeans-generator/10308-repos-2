package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/crave"
   "fmt"
   "log"
   "os"
)

var configs = []config{
   {PlayReady: "!"},
   {Username: "!"},
   {Password: "!"},
   {Profile: "!"},
   {Address: "!"},
   {Dash: "!"},
   {Do: "username password"},
   {Do: "profile"},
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
   Username  string
   Password  string
   Profile   string
   Address   string
   Dash      string
   Do        string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("crave write")
      log.Print("crave read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("crave.txt", configs)
   }
   err := maya.ConfigRead("crave.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "username password":
      return c.do_username_password()
   case "profile":
      return c.do_profile()
   case "address":
      return c.do_address()
   case "dash":
      return c.do_dash()
   }
   return nil
}

func (c *config) do_username_password() error {
   account_token, err := crave.PerformLogin(c.Username, c.Password)
   if err != nil {
      return err
   }
   profiles, err := crave.GetProfiles(account_token)
   if err != nil {
      return err
   }
   for i, profile := range profiles {
      if i >= 1 {
         fmt.Println()
      }
      fmt.Println(&profile)
   }
   return maya.CacheWrite(account_token)
}
