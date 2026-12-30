package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/cineMember"
   "log"
   "os"
)

var configs = []config{
   {Email: "!"},
   {Password: "!"},
   {Address: "https://cinemember.nl/nl/title/468845/the-worst-person-in-the-world"},
   {Dash: "p0va0br6000000"},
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
   Email    string
   Password string
   Address  string
   Dash     string
   Do       string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("cineMember write")
      log.Print("cineMember read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("cineMember.txt", configs)
   }
   err := maya.ConfigRead("cineMember.txt", c)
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

func (c *config) do_address() error {
   phpSessId := &cineMember.Cookie{}
   err := maya.CacheRead(phpSessId)
   if err != nil {
      return err
   }
   id, err := cineMember.FetchId(c.Address)
   if err != nil {
      return err
   }
   stream, err := cineMember.FetchStream(phpSessId, id)
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   manifest.Url, err = stream.GetDash()
   if err != nil {
      return err
   }
   err = manifest.DashList()
   if err != nil {
      return err
   }
   return maya.CacheWrite(&manifest)
}

func (c *config) do_dash() error {
   var manifest maya.Manifest
   err := maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   return manifest.DashDownload(c.Dash, nil)
}

func (c *config) do_email_password() error {
   phpSessId, err := cineMember.GetPhpSessId()
   if err != nil {
      return err
   }
   err = cineMember.FetchLogin(phpSessId, c.Email, c.Password)
   if err != nil {
      return err
   }
   return maya.CacheWrite(phpSessId)
}
