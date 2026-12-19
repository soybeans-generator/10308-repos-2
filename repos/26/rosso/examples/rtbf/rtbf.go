package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/rtbf"
   "log"
   "os"
)

func main() {
   log.SetFlags(log.Ltime)
   err := new(settings).do()
   if err != nil {
      log.Fatal(err)
   }
}

type settings struct {
   settings maya.FlagBool
   Widevine maya.FlagString
   address  maya.FlagString
   dash_id  maya.FlagString
   email    maya.FlagString
   password maya.FlagString
}

func (*settings) Cache() string {
   return "rosso/examples/rtbf/settings"
}

func (s *settings) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &s.settings},
      {Name: "widevine-folder", Value: &s.Widevine},
      {Name: "email", Value: &s.email, Needs: []string{"password"}},
      {Name: "password", Value: &s.password, Needs: []string{"email"}},
      {Name: "address", Value: &s.address},
      {Name: "dash-id", Value: &s.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   if s.settings {
      return maya.CachePrint(s)
   }
   if flags.IsSet(&s.Widevine) {
      return maya.CacheEncode(s)
   }
   if s.email != "" {
      if s.password != "" {
         return s.do_email_password()
      }
   }
   if s.address != "" {
      return s.do_address()
   }
   if s.dash_id != "" {
      return s.do_dash_id()
   }
   return flags.Usage(os.Stderr, "rtbf")
}

func (s *settings) do_address() error {
   var account rtbf.Account
   err := maya.CacheDecode(&account)
   if err != nil {
      return err
   }
   path, err := rtbf.GetPath(string(s.address))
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

func (s *settings) do_dash_id() error {
   var (
      entitlement rtbf.Entitlement
      manifest    maya.Manifest
   )
   err := maya.CacheDecode(&entitlement, &manifest)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(s.dash_id), &maya.Options{
      Device:  string(s.Widevine),
      Drm:     maya.DrmWidevine,
      License: entitlement.FetchWidevine,
   })
}

func (s *settings) do_email_password() error {
   account, err := rtbf.FetchAccount(string(s.email), string(s.password))
   if err != nil {
      return err
   }
   return maya.CacheEncode(account)
}
