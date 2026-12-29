package cli

import (
	"fmt"

	"github.com/TheManticoreProject/Manticore/logger"
)

// ConfigureLogging applies the output settings shared by all modes.
func ConfigureLogging(debug, noColors bool, logFile string) error {
	if debug {
		logger.SetLevel(logger.LevelDebug)
	} else {
		logger.SetLevel(logger.LevelInfo)
	}
	logger.SetTimePrecision(logger.Seconds)
	logger.SetNoColors(noColors)

	if logFile != "" {
		if err := logger.LogToFile(logFile); err != nil {
			return fmt.Errorf("error opening log file: %w", err)
		}
	}
	return nil
}
