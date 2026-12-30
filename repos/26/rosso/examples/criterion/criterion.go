package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/criterion"
   "fmt"
   "log"
   "os"
)

var configs = []config{
   {Do: "dash"},
   {Do: "device code"},
   {Do: "media"},
   {Do: "token"},
   {Media: "cnStYoEF"},
   {Widevine: "L3 MIRC Electronics Ltd. ONIDA - Android TV"},
   {Dash: "video_avc1_2001=2242103"},
}

// do_device_code is step one of the login: it asks login.criterion.com for a
// code pair, shows it, and caches the DeviceCode so do_token can pick it up.
func do_device_code() error {
   code, err := criterion.RequestDeviceCode()
   if err != nil {
      return err
   }
   fmt.Fprintf(os.Stderr, "open %v\n", code.VerificationURIComplete)
   fmt.Fprintf(os.Stderr, "or open %v and enter %v\n", code.VerificationURI, code.UserCode)
   fmt.Fprintf(os.Stderr, "then run -token, code expires in %v seconds\n", code.ExpiresIn)
   return maya.CacheWrite(code)
}

// do_token is step two: one POST with the cached device code, once the request
// has been approved.
func do_token() error {
   var code criterion.DeviceCode
   err := maya.CacheRead(&code)
   if err != nil {
      return err
   }
   token, err := criterion.RequestToken(code.DeviceCode)
   if err != nil {
      return err
   }
   return maya.CacheWrite(token)
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   Dash     string
   Do       string
   Media    string
   Widevine string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("criterion write")
      log.Print("criterion read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("criterion.txt", configs)
   }
   err := maya.ConfigRead("criterion.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "device code":
      return do_device_code()
   case "token":
      return do_token()
   case "media":
      return c.do_media()
   case "dash":
      return c.do_dash()
   }
   return nil
}
func (c *config) do_dash() error {
   var manifest maya.Manifest
   err := maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   var source criterion.Source
   err = maya.CacheRead(&source)
   if err != nil {
      return err
   }
   return manifest.DashDownload(c.Dash, &maya.Options{
      Drm:     maya.DrmWidevine,
      License: source.FetchWidevine,
      Device:  c.Widevine,
   })
}

func (c *config) do_media() error {
   var token criterion.TokenSet
   err := maya.CacheRead(&token)
   if err != nil {
      return err
   }
   next, err := criterion.RequestRefresh(token.RefreshToken)
   if err != nil {
      return err
   }
   session := criterion.Session{Token: next.AccessToken}
   playback, err := session.FetchPlayback(c.Media)
   if err != nil {
      return err
   }
   source, err := playback.GetDash()
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: source.File}
   err = manifest.DashList()
   if err != nil {
      return err
   }
   err = maya.CacheWrite(&manifest)
   if err != nil {
      return err
   }
   err = maya.CacheWrite(next)
   if err != nil {
      return err
   }
   return maya.CacheWrite(source)
}
