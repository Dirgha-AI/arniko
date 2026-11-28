module example.com/depsfx

go 1.21

require (
	golang.org/x/text v0.3.0
	gopkg.in/yaml.v2 v2.4.0 // indirect
)

require example.com/internal v0.0.0

replace example.com/internal => ../internal
