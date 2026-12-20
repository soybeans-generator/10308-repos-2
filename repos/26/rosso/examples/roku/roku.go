package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/roku"
   "fmt"
   "log"
   "os"
)

func main() {
   log.SetFlags(log.Ltime)
   if err := new(client).do(); err != nil {
      log.Fatal(err)
   }
}

type client struct {
   settings           maya.FlagBool
   Widevine           maya.FlagString
   account_activation maya.FlagBool
   activation_status  maya.FlagBool
   roku_id            maya.FlagString
   use_account        maya.FlagBool
   dash_id            maya.FlagString
}

func (*client) Cache() string {
   return "rosso/examples/roku/client"
}

func (c *client) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &c.settings},
      {Name: "widevine-folder", Value: &c.Widevine},
      {Name: "account-activation", Value: &c.account_activation},
      {Name: "activation-status", Value: &c.activation_status},
      {Name: "roku-id", Value: &c.roku_id},
      {Name: "use-account", Value: &c.use_account, Needs: []string{"roku-id"}},
      {Name: "dash-id", Value: &c.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   switch {
   case bool(c.settings):
      return maya.CachePrint(c)
   case flags.IsSet(&c.Widevine):
      return maya.CacheEncode(c)
   case bool(c.account_activation):
      return c.do_account_activation()
   case bool(c.activation_status):
      return c.do_activation_status()
   case c.roku_id != "":
      return c.do_roku_id()
   case c.dash_id != "":
      return c.do_dash_id()
   }
   return flags.Usage(os.Stderr, "roku")
}

func (c *client) do_account_activation() error {
   account_token, err := roku.GetAccountToken(nil)
   if err != nil {
      return err
   }
   account_activation, err := roku.CreateAccountActivation(account_token)
   if err != nil {
      return err
   }
   fmt.Println(account_activation)
   return maya.CacheEncode(account_activation, account_token)
}

func (c *client) do_activation_status() error {
   account_activation := &roku.AccountActivation{}
   account_token := &roku.AccountToken{}
   err := maya.CacheDecode(account_activation, account_token)
   if err != nil {
      return err
   }
   activation_status, err := roku.GetActivationStatus(
      account_token, account_activation,
   )
   if err != nil {
      return err
   }
   return maya.CacheEncode(activation_status)
}

func (c *client) do_dash_id() error {
   var (
      manifest maya.Manifest
      playback roku.Playback
   )
   err := maya.CacheDecode(&manifest, &playback)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.Widevine),
      Drm:     maya.DrmWidevine,
      License: playback.LicenseWidevine,
   })
}

func (c *client) do_roku_id() error {
   var status *roku.ActivationStatus
   if c.use_account {
      status = &roku.ActivationStatus{}
      err := maya.CacheDecode(status)
      if err != nil {
         return err
      }
   }
   account_token, err := roku.GetAccountToken(status)
   if err != nil {
      return err
   }
   playback, err := roku.GetPlayback(account_token, string(c.roku_id))
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: playback.Url}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(account_token, &manifest, playback)
}
