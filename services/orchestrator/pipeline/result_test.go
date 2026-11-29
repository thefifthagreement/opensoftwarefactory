package pipeline

import (
	"strings"
	"testing"
)

func TestValidateResultSteps(t *testing.T) {
	definition := func(second Step) Definition {
		return Definition{Name: "demo", Version: 1, Steps: []Step{
			{ID: "write", Service: AgentService, Agent: "demo/a@v1", Result: true},
			second,
		}}
	}
	d := definition(Step{ID: "check", Service: GateService, Question: "Go?", DependsOn: []string{"write"}})
	if err := Validate(&d); err != nil {
		t.Fatalf("an agent step can be a result: %v", err)
	}
	for _, step := range []Step{
		{ID: "check", Service: GateService, Question: "Go?", DependsOn: []string{"write"}, Result: true},
		{ID: "collect", Service: MergeService, DependsOn: []string{"write"}, Result: true},
		{ID: "gather", Service: BatchService, Size: 2, DependsOn: []string{"write"}, Result: true},
		{ID: "pod", Service: DevPodService, Repository: "demo", SourceBranch: "main", WorkBranch: "agent/{run}", Result: true},
		{ID: "stop", Service: DevPodStopService, DependsOn: []string{"write"}, Result: true},
	} {
		d := definition(step)
		if err := Validate(&d); err == nil || !strings.Contains(err.Error(), "sets result") {
			t.Fatalf("a %s step marked as a result: %v", step.Service, err)
		}
	}
}
