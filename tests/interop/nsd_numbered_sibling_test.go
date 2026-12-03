package interop

import (
	"testing"

	"github.com/otfabric/go-iec61850-model/model"
	"github.com/otfabric/go-iec61850-model/presence"
)

func TestNumberedSibling(t *testing.T) {
	elements := []presence.Element{
		{Name: "Input", Presence: model.PresenceCondition{Name: "OmultiRange", Args: "3, 5"}},
		{Name: "ExactRef", Presence: model.PresenceCondition{Name: "MF", Args: "Input03"}},
	}
	for _, test := range []struct {
		present []string
		valid   bool
	}{
		{[]string{"Input03", "ExactRef"}, true},
		{[]string{"Input03"}, false},
		{[]string{"Input05", "ExactRef"}, false},
		{[]string{"Input05"}, true},
		{[]string{"Input3", "ExactRef"}, false},
	} {
		report := presence.Evaluate("LLN0", elements, &presence.Instance{Present: test.present})
		if report.OK() != test.valid {
			t.Errorf("%v: expected valid=%v, results=%v", test.present, test.valid, report.Results)
		}
	}
}
