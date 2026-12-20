package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/rtbf"
   "log"
   "os"
)

func main() {
   log.SetFlags(log.Ltime)
   err := new(client).do()
   if err != nil {
      log.Fatal(err)
   }
}

type client struct {
   settings maya.FlagBool
   Widevine maya.FlagString
   email    maya.FlagString
   password maya.FlagString
   address  maya.FlagString
   dash_id  maya.FlagString
}

func (*client) Cache() string {
   return "rosso/examples/rtbf/client"
}

func (c *client) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &c.settings},
      {Name: "widevine-folder", Value: &c.Widevine},
      {Name: "email", Value: &c.email, Needs: []string{"password"}},
      {Name: "password", Value: &c.password, Needs: []string{"email"}},
      {Name: "address", Value: &c.address},
      {Name: "dash-id", Value: &c.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   if c.settings {
      return maya.CachePrint(c)
   }
   if flags.IsSet(&c.Widevine) {
      return maya.CacheEncode(c)
   }
   if c.email != "" {
      if c.password != "" {
         return c.do_email_password()
      }
   }
   if c.address != "" {
      return c.do_address()
   }
   if c.dash_id != "" {
      return c.do_dash_id()
   }
   return flags.Usage(os.Stderr, "rtbf")
}

func (c *client) do_address() error {
   var account rtbf.Account
   err := maya.CacheDecode(&account)
   if err != nil {
      return err
   }
   path, err := rtbf.GetPath(string(c.address))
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
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(entitlement, &manifest)
}

func (c *client) do_dash_id() error {
   var (
      entitlement rtbf.Entitlement
      manifest    maya.Manifest
   )
   err := maya.CacheDecode(&entitlement, &manifest)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.Widevine),
      Drm:     maya.DrmWidevine,
      License: entitlement.FetchWidevine,
   })
}

func (c *client) do_email_password() error {
   account, err := rtbf.FetchAccount(string(c.email), string(c.password))
   if err != nil {
      return err
   }
   return maya.CacheEncode(account)
}
