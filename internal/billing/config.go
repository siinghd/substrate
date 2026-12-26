package billing

import "github.com/substrate-sh/substrate/internal/config"

// PlanFromConfig is the price list of every organisation without a plan of its
// own. The API quotes from it and noded and the cell invoice from it, so it
// exists once.
func PlanFromConfig(b config.BillingConfig) Plan {
	return Plan{
		ID: b.PlanID, Name: b.PlanID, Currency: b.Currency,
		IncludedCents: b.IncludedCents, MinimumCents: b.MinimumCents,
		Prices: []Price{
			{Unit: UnitSandboxSecond, NanoCents: b.SandboxSecondNanoCents},
			{Unit: UnitCPUSecond, NanoCents: b.CPUSecondNanoCents},
			{Unit: UnitGiBHour, NanoCents: b.GiBHourNanoCents},
			{Unit: UnitEgressGB, NanoCents: b.EgressGBNanoCents},
		},
	}
}
