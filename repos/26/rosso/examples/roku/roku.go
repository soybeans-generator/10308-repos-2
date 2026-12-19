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
   if err := new(settings).do(); err != nil {
      log.Fatal(err)
   }
}

type settings struct {
   settings           maya.FlagBool
   Widevine           maya.FlagString
   account_activation maya.FlagBool
   activation_status  maya.FlagBool
   dash_id            maya.FlagString
   roku_id            maya.FlagString
   use_account        maya.FlagBool
}

func (*settings) Cache() string {
   return "rosso/examples/roku/settings"
}

func (s *settings) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &s.settings},
      {Name: "widevine-folder", Value: &s.Widevine},
      {Name: "account-activation", Value: &s.account_activation},
      {Name: "activation-status", Value: &s.activation_status},
      {Name: "roku-id", Value: &s.roku_id},
      {Name: "use-account", Value: &s.use_account, Needs: []string{"roku-id"}},
      {Name: "dash-id", Value: &s.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   switch {
   case bool(s.settings):
      return maya.CachePrint(s)
   case flags.IsSet(&s.Widevine):
      return maya.CacheEncode(s)
   case bool(s.account_activation):
      return s.do_account_activation()
   case bool(s.activation_status):
      return s.do_activation_status()
   case s.roku_id != "":
      return s.do_roku_id()
   case s.dash_id != "":
      return s.do_dash_id()
   }
   return flags.Usage(os.Stderr, "roku")
}

func (s *settings) do_account_activation() error {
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

func (s *settings) do_activation_status() error {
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

func (s *settings) do_dash_id() error {
   var (
      manifest maya.Manifest
      playback roku.Playback
   )
   err := maya.CacheDecode(&manifest, &playback)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(s.dash_id), &maya.Options{
      Device:  string(s.Widevine),
      Drm:     maya.DrmWidevine,
      License: playback.LicenseWidevine,
   })
}

func (s *settings) do_roku_id() error {
   var status *roku.ActivationStatus
   if s.use_account {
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
   playback, err := roku.GetPlayback(account_token, string(s.roku_id))
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: playback.Url}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(account_token, &manifest, playback)
}
