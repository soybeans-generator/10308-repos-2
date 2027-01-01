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

func (c *config) do_address() error {
   var account rtbf.Account
   err := maya.CacheRead(&account)
   if err != nil {
      return err
   }
   path, err := rtbf.GetPath(c.Address)
   if err != nil {
      return err
   }
   asset_id, err := rtbf.FetchAssetId(path)
   if err != nil {
      return err
   }
   identity, err := account.Identity()
   if err != nil {
      return err
   }
   session, err := identity.Session()
   if err != nil {
      return err
   }
   entitlement, err := session.Entitlement(asset_id)
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   manifest.Url, err = entitlement.GetDash()
   if err != nil {
      return err
   }
   err = manifest.DashList()
   if err != nil {
      return err
   }
   err = maya.CacheWrite(entitlement)
   if err != nil {
      return err
   }
   return maya.CacheWrite(&manifest)
}
func (c *config) do_dash() error {
   var entitlement rtbf.Entitlement
   err := maya.CacheRead(&entitlement)
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   err = maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   return manifest.DashDownload(c.Dash, &maya.Options{
      Drm:     maya.DrmWidevine,
      License: entitlement.FetchWidevine,
      Device:  c.Widevine,
   })
}

func (c *config) do_email_password() error {
   account, err := rtbf.FetchAccount(c.Email, c.Password)
   if err != nil {
      return err
   }
   return maya.CacheWrite(account)
}
