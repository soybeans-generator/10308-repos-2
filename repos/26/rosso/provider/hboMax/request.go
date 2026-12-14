package hboMax // request.go

import (
   "cmp"
   "encoding/json/v2"
   "errors"
   "fmt"
   "net/http"
   "net/url"
   "slices"
   "strings"
)

func StRequest() (*Cookie, error) {
   req, err := http.NewRequest(
      http.MethodGet,
      "https://default.prd.api.hbomax.com/token?realm=bolt",
      nil,
   )
   if err != nil {
      return nil, err
   }
   req.Header.Set("x-device-info", device_info)
   req.Header.Set("x-disco-client", disco_client)
   req.Header.Set("x-disco-params", disco_params)

   resp, err := doReq(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   for _, each := range resp.Cookies() {
      if each.Name == "st" {
         return &Cookie{Name: each.Name, Value: each.Value}, nil
      }
   }
   return nil, errors.New("named cookie not present")
}

// Entity represents a single unified node in the Max API response
type Entity struct {
   Attributes struct {
      Name          string `json:"name"`
      Alias         string `json:"alias"`
      ShowType      string `json:"showType"`
      VideoType     string `json:"videoType"`
      MaterialType  string `json:"materialType"`
      Description   string `json:"description"`
      SeasonNumber  int    `json:"seasonNumber"`
      EpisodeNumber int    `json:"episodeNumber"`
      AirDate       string `json:"airDate"`
   } `json:"attributes"`
   Id            string `json:"id"`
   Relationships struct {
      Edit struct {
         Data Resource `json:"data"`
      } `json:"edit"`
      Items struct {
         Data []Resource `json:"data"`
      } `json:"items"`
      Show struct {
         Data Resource `json:"data"`
      } `json:"show"`
      Video struct {
         Data Resource `json:"data"`
      } `json:"video"`
   } `json:"relationships"`
   Type string `json:"type"`
}

func MovieRequest(token, movieId string) ([]*Entity, error) {
   values := url.Values{}
   values.Set("page[items.size]", "1")
   parsedUrl := &url.URL{
      Path:     "/cms/routes/movie/" + movieId,
      RawQuery: values.Encode(),
   }
   return entity_request(token, parsedUrl)
}

func MovieResults(entities []*Entity) []*Entity {
   var movies []*Entity
   for _, item := range entities {
      // Identify the primary video entity for the movie
      if item.Type == "video" && item.Attributes.VideoType == "MOVIE" {
         movies = append(movies, item)
      }
   }
   return movies
}

func SearchRequest(token, query string) ([]*Entity, error) {
   values := url.Values{}
   values.Set("contentFilter[query]", query)
   parsedUrl := &url.URL{
      Path:     "/cms/routes/search/result",
      RawQuery: values.Encode(),
   }
   return entity_request(token, parsedUrl)
}

func SearchResults(entities []*Entity) ([]*Entity, error) {
   // Pre-allocate map capacity for better performance
   entitiesMap := make(map[string]*Entity, len(entities))
   var searchResultsCollection *Entity

   // Combine map building and target collection searching into a single loop
   for _, each := range entities {
      entitiesMap[each.Id] = each

      if searchResultsCollection == nil && each.Type == "collection" && each.Attributes.Alias == "search-page-rail-results" {
         searchResultsCollection = each
      }
   }

   if searchResultsCollection == nil {
      return nil, fmt.Errorf("could not find the search results collection in the response payload")
   }

   var results []*Entity
   for _, itemRes := range searchResultsCollection.Relationships.Items.Data {
      colItem, exists := entitiesMap[itemRes.Id]
      if !exists {
         continue
      }

      targetId := colItem.Relationships.Show.Data.Id
      if targetId == "" {
         targetId = colItem.Relationships.Video.Data.Id
      }

      if targetId == "" {
         continue
      }

      mediaEntity, exists := entitiesMap[targetId]
      if !exists {
         continue
      }

      // Append the actual show/movie entity
      results = append(results, mediaEntity)
   }
   return results, nil
}

func SeasonRequest(token, showId string, seasonNumber int) ([]*Entity, error) {
   values := url.Values{}
   values.Set("pf[show.id]", showId)
   values.Set("pf[seasonNumber]", fmt.Sprint(seasonNumber))
   parsedUrl := &url.URL{
      Path:     "/cms/collections/generic-show-page-rail-episodes-tabbed-content",
      RawQuery: values.Encode(),
   }
   return entity_request(token, parsedUrl)
}

func SeasonResults(entities []*Entity) []*Entity {
   var results []*Entity
   for _, item := range entities {
      if item.Type == "video" && item.Attributes.MaterialType == "EPISODE" {
         results = append(results, item)
      }
   }
   // Sort episodes by EpisodeNumber using the modern slices.SortFunc
   slices.SortFunc(results, func(entityA, entityB *Entity) int {
      return cmp.Compare(entityA.Attributes.EpisodeNumber, entityB.Attributes.EpisodeNumber)
   })
   return results
}

// String implements the fmt.Stringer interface to provide a clean visual
// output for the Entity
func (e *Entity) String() string {
   data := &strings.Builder{}
   if e.Attributes.MaterialType == "EPISODE" {
      fmt.Fprintf(data, "Episode: %d\n", e.Attributes.EpisodeNumber)
   }
   if e.Attributes.ShowType != "" {
      fmt.Fprintf(data, "Show Type: %s\n", e.Attributes.ShowType)
   } else if e.Attributes.VideoType != "" {
      fmt.Fprintf(data, "Video Type: %s\n", e.Attributes.VideoType)
   }
   fmt.Fprintf(data, "Name: %s\n", e.Attributes.Name)
   if e.Type == "video" {
      fmt.Fprintf(data, "Edit ID: %s\n", e.Relationships.Edit.Data.Id)
   } else {
      fmt.Fprintf(data, "ID: %s\n", e.Id)
   }
   return strings.TrimSpace(data.String())
}

type Initiate struct {
   LinkingCode string `json:"linkingCode"`
   TargetUrl   string `json:"targetUrl"`
}

func InitiateRequest(st *Cookie, market string) (*Initiate, error) {
   address := url.URL{
      Scheme: "https",
      Host:   fmt.Sprintf("default.any-%v.prd.api.discomax.com", market),
      Path:   "/authentication/linkDevice/initiate",
   }
   req, err := http.NewRequest(http.MethodPost, address.String(), nil)
   if err != nil {
      return nil, err
   }

   req.Header.Set("cookie", st.String())
   req.Header.Set("x-device-info", device_info)
   req.Header.Set("x-disco-client", disco_client)
   req.Header.Set("x-disco-params", disco_params)

   resp, err := doReq(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   if resp.StatusCode != http.StatusOK {
      return nil, errors.New(resp.Status)
   }

   var result struct {
      Data struct {
         Attributes Initiate `json:"attributes"`
      } `json:"data"`
   }
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }
   return &result.Data.Attributes, nil
}

func (i *Initiate) String() string {
   var data strings.Builder
   data.WriteString("target URL: ")
   data.WriteString(i.TargetUrl)
   data.WriteString("\nlinking code: ")
   data.WriteString(i.LinkingCode)
   return data.String()
}

type Login struct {
   Token string `json:"token"`
}

// you must
// /authentication/linkDevice/initiate
// first or this will always fail
func LoginRequest(st *Cookie) (*Login, error) {
   req, err := http.NewRequest(http.MethodPost, "https://default.prd.api.hbomax.com/authentication/linkDevice/login", nil)
   if err != nil {
      return nil, err
   }

   req.Header.Set("cookie", st.String())
   req.Header.Set("x-device-info", device_info)
   req.Header.Set("x-disco-client", disco_client)
   req.Header.Set("x-disco-params", disco_params)

   resp, err := doReq(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   var result struct {
      Errors APIErrors `json:"errors"`
      Data   struct {
         Attributes Login `json:"attributes"`
      } `json:"data"`
   }
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }
   if len(result.Errors) > 0 {
      return nil, result.Errors
   }
   return &result.Data.Attributes, nil
}

func (*Login) CachePath() string {
   return "rosso/provider/hboMax/Login"
}

type Playback struct {
   Drm struct {
      Schemes struct {
         PlayReady *Scheme `json:"playready,case:ignore"`
         Widevine  *Scheme `json:"widevine,case:ignore"`
      } `json:"schemes"`
   } `json:"drm"`
   Errors   APIErrors `json:"errors"`
   Fallback struct {
      Manifest struct {
         Url string `json:"url"` // _fallback.mpd:1080p, .mpd:4K
      } `json:"manifest"`
   } `json:"fallback"`
   Manifest struct {
      Url string `json:"url"` // 1080p
   } `json:"manifest"`
}

// Resource represents a relationship pointer in the JSON:API graph
type Resource struct {
   Id   string `json:"id"`
   Type string `json:"type"`
}

type Scheme struct {
   LicenseUrl string `json:"licenseUrl"`
}
