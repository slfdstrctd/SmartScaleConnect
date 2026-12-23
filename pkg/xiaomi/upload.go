package xiaomi

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/AlexxIT/SmartScaleConnect/pkg/core"
)

// manualSource is used by Mi Fitness for weights added by hand
const manualSource = "xiaomiwear_app_manually"

// record is a raw Mi Fitness weight, sid + key + time is its unique ID
type record struct {
	Sid        string `json:"sid"`
	Key        string `json:"key"`
	Time       int64  `json:"time"`
	Value      string `json:"value"`
	ZoneOffset int    `json:"zone_offset"`
	//UpdateTime int    `json:"update_time"`
	ZoneName string `json:"zone_name,omitempty"`
}

// AddWeights uploads weights to the Mi Fitness region from the last GetFilterWeights.
// Weights with the same date are overwritten, so they shouldn't be deleted before.
func (c *Client) AddWeights(weights []*core.Weight) error {
	// source can have wrong dates, such weights can't be read back and deleted
	maxDate := time.Now().Add(24 * time.Hour)
	valid := slices.DeleteFunc(slices.Clone(weights), func(w *core.Weight) bool {
		return w.Date.Unix() <= 0 || w.Date.After(maxDate)
	})

	// Mi Fitness app also uploads no more than 60 items at once
	for chunk := range slices.Chunk(valid, 60) {
		items := make([]record, 0, len(chunk))

		for _, w := range chunk {
			item := c.record(w)

			value := map[string]any{"time": w.Date.Unix()}
			if item.Value != "" {
				// keep params that the source doesn't have
				if err := json.Unmarshal([]byte(item.Value), &value); err != nil {
					return err
				}
			}

			for k, v := range weightValues(w) {
				if v != 0 {
					value[k] = v
				}
			}

			data, err := json.Marshal(value)
			if err != nil {
				return err
			}

			item.Value = string(data)
			items = append(items, item)
		}

		if err := c.changeData("up_fitness_data", "data_list", items); err != nil {
			return err
		}
	}

	if n := len(weights) - len(valid); n > 0 {
		return fmt.Errorf("xiaomi: skipped %d weights with wrong date", n)
	}

	return nil
}

func (c *Client) DeleteWeight(weight *core.Weight) error {
	r := c.record(weight)
	return c.changeData("delete_fitness_data", "keys", []map[string]any{
		{"sid": r.Sid, "key": r.Key, "time": r.Time},
	})
}

// Equal skips values missing in the source, because AddWeights keeps them
func (c *Client) Equal(src, dst *core.Weight) bool {
	values := weightValues(dst)
	for k, v := range weightValues(src) {
		// 0.1 is a step of the scales, but 70.0-69.9 is a bit less than 0.1
		if v != 0 && math.Abs(float64(v-values[k])) >= 0.09 {
			return false
		}
	}
	return true
}

func (c *Client) changeData(method, key string, items any) error {
	baseURL := MiFitnessURL(c.region)
	if baseURL == "" || c.region == "" {
		return fmt.Errorf("xiaomi: unsupported region: %q", c.region)
	}

	params, err := json.Marshal(map[string]any{
		"phone_id": fmt.Sprintf("ssc_%d", c.userID),
		key:        items,
	})
	if err != nil {
		return err
	}

	data, err := c.Request(baseURL, "/app/v1/data/"+method, string(params), nil)
	if err != nil {
		return err
	}

	var res struct {
		Result bool `json:"result"`
	}
	if err = json.Unmarshal(data, &res); err != nil {
		return err
	}
	if !res.Result {
		return errors.New("xiaomi: " + method + " rejected")
	}

	return nil
}

// record returns the existing record with the same date or a new one
func (c *Client) record(w *core.Weight) record {
	if r, ok := c.records[w.Date.Unix()]; ok {
		return r
	}

	sid := w.Source
	if sid == "" {
		sid = manualSource
	}
	_, offset := w.Date.Local().Zone() // offset on the weighing date

	return record{Sid: sid, Key: "weight", Time: w.Date.Unix(), ZoneOffset: offset}
}

func weightValues(w *core.Weight) map[string]float32 {
	return map[string]float32{
		"weight":               w.Weight,
		"bmi":                  w.BMI,
		"body_fat_rate":        w.BodyFat,
		"moisture_rate":        w.BodyWater,
		"bone_mass":            w.BoneMass,
		"body_age":             float32(w.MetabolicAge),
		"muscle_mass":          w.MuscleMass,
		"protein_mass":         w.ProteinMass,
		"visceral_fat":         float32(w.VisceralFat),
		"basal_metabolism":     float32(w.BasalMetabolism),
		"body_score":           float32(w.BodyScore),
		"bpm":                  float32(w.HeartRate),
		"skeletal_muscle_mass": w.SkeletalMuscleMass,
	}
}
