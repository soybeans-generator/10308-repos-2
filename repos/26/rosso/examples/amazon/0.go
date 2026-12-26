package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/amazon"
   "fmt"
   "log"
   "os"
)

var configs = []config{
   {BitrateAdaptation: "CBR"},
   {BitrateAdaptation: "CVBR"},
   {Do: "complete login"},
   {Do: "initiate login"},
   {Do: "playback"},
   {Do: "title"},
   {DynamicRange: "DolbyVision"},
   {DynamicRange: "HDR10"},
   {DynamicRange: "None"},
   {VideoCodec: "H264"},
   {VideoCodec: "H265"},
}

func cache(s string) string {
   fmt.Sprintf("41.neocities.org/rosso/provider/amazon.%v.json", s)
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   BitrateAdaptation string
   DeviceTypeId      string
   Do                string
   DynamicRange      string
   VideoCodec        string
   PlayReady         string
   Dash              string
   Title             string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("amazon write")
      log.Print("amazon read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("amazon.txt", configs)
   }
   err := maya.ConfigRead("amazon.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "initiate login":
      return c.do_initiate_login()
   case "complete login":
      return c.do_complete_login()
   case "title":
      return c.do_title()

   case "playback":
      return c.do_playback()
   case "dash":
      return c.do_dash()
   }
   return nil
}

func (c *config) do_complete_login() error {
   code_pair := amazon.CodePair{}
   err := maya.CacheRead(cache("CodePair"), code_pair)
   if err != nil {
      return err
   }
   token_pair, err := amazon.PollRegister(code_pair, c.DeviceTypeId)
   if err != nil {
      return err
   }
   return maya.CacheWrite(cache("TokenPair"), token_pair)
}

func (c *config) do_initiate_login() error {
   codes, err := amazon.CreateCodePair(c.DeviceTypeId)
   if err != nil {
      return fmt.Errorf("failed to create code pair: %v", err)
   }
   fmt.Println(codes)
   return maya.CacheWrite(cache("CodePair"), codes)
}

func (c *config) do_playback() error {
   var token_pair amazon.TokenPair
   err := maya.CacheRead(cache("TokenPair"), &token_pair)
   if err != nil {
      return err
   }
   err = token_pair.Refresh()
   if err != nil {
      return err
   }
   profile, err := amazon.GetPrimaryProfile(&token_pair, c.DeviceTypeId)
   if err != nil {
      return err
   }
   actor_token, err := amazon.GetActorToken(&token_pair, profile, c.DeviceTypeId)
   if err != nil {
      return err
   }
   resource, err := amazon.GetItemDetails(actor_token, c.Title, c.DeviceTypeId)
   if err != nil {
      return err
   }
   metadata, err := resource.GetPlaybackExperienceMetadata()
   if err != nil {
      return err
   }
   playback := amazon.VodPlaybackParams{
      ActorToken:                 actor_token,
      BitrateAdaptation:          c.BitrateAdaptation,
      DRMType:                    "PlayReady",
      DeviceTypeID:               c.DeviceTypeId,
      DynamicRangeFormat:         c.DynamicRange,
      MaxVideoResolution:         "2160p",
      PlaybackExperienceMetadata: metadata,
      TitleId:                    c.Title,
      VideoCodec:                 c.VideoCodec,
   }
   resources, err := playback.Fetch()
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   manifest.Url, err = resources.PlaybackUrl()
   if err != nil {
      return err
   }
   err = manifest.DashList()
   if err != nil {
      return err
   }
   err = maya.CacheWrite("41.neocities.org/maya.Manifest.json", manifest)
   if err != nil {
      return err
   }
   err = maya.CacheWrite(cache("ActorToken"), actor_token)
   if err != nil {
      return err
   }
   return maya.CacheWrite(cache("PlaybackExperienceMetadata"), metadata)
}

func (c *config) do_title() error {
   resource, err := amazon.GetItemDetails(nil, c.Title, c.DeviceTypeId)
   if err != nil {
      return err
   }
   fmt.Println(resource)
   return nil
}
