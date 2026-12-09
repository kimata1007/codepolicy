// Package golang extracts language-independent operations from resolved Go calls.
package golang

import (
	"sort"
	"strings"

	goanalyzer "github.com/kimata1007/codepolicy/internal/analyzer/golang"
)

// Operation describes a recognized side-effecting library call. Target retains
// the resolved symbol for evidence and policy-specific interpretation.
type Operation struct {
	Kind                             string
	CallKind                         string
	Caller                           string
	Target                           string
	Resolution                       string
	File                             string
	Line                             int
	Column                           int
	Package                          string
	Symbol                           string
	Destination                      string
	DestinationResolution            string
	RequestMethod                    string
	RequestPath                      string
	RequestTimeoutNanos              int64
	RequestTimeoutResolution         string
	DatabaseTimeoutNanos             int64
	DatabaseTimeoutResolution        string
	CancellationResolution           string
	RetryCallback                    string
	RetryCallbackResolution          string
	RetryLimitResolution             string
	CircuitBreakerCallback           string
	CircuitBreakerCallbackResolution string
	RequestScheme                    string
	RequestSchemeResolution          string
	RequestResolution                string
	DurationNanos                    int64
	DurationResolution               string
	SSAOperationID                   string
	SSAReceiverValueID               string
	SSAReceiverType                  string
	LockMode                         string
	DatabaseTable                    string
	DatabaseTableResolution          string
	DatabaseQueryValueID             string
	DatabaseQueryResolution          string
}

// Extract recognizes a conservative set of standard-library operations. It
// requires a resolved external symbol and leaves unknown calls unclassified.
func Extract(calls []goanalyzer.Call) []Operation {
	var operations []Operation
	for _, call := range calls {
		if call.Target == "" {
			continue
		}
		target := call.Target
		if call.SemanticTarget != "" {
			target = call.SemanticTarget
		}
		packagePath, symbol := splitTarget(target)
		aeadSeal := isAEADSealCall(call, packagePath, symbol)
		kind := classify(packagePath, symbol)
		if isPotentialProcessTermination(call, symbol) {
			kind = "reliability.panic"
		}
		if call.Resolution != "external" && !(call.Resolution == "exact" && kind != "") && !(call.Resolution == "possible" && kind == "reliability.panic") && !aeadSeal {
			continue
		}
		if aeadSeal {
			kind = "data.encrypt"
		}
		table, tableResolution := "", "unsupported"
		queryResolution := "unknown"
		if strings.HasPrefix(kind, "database.") {
			if call.StringArgument != "<dynamic>" {
				table, tableResolution = databaseTable(call.StringArgument)
			}
			if call.StringArgument != "" && call.StringArgument != "<dynamic>" {
				queryResolution = "literal"
			} else if call.DatabaseQueryValueID != "" {
				queryResolution = "dynamic"
			}
		}
		var kinds []string
		if kind != "" {
			kinds = append(kinds, kind)
		}
		if kind != "reliability.panic" && isPanicCall(packagePath, symbol) {
			kinds = append(kinds, "reliability.panic")
		}
		if acquiresResource(packagePath, symbol) {
			kinds = append(kinds, "resource.acquire")
		}
		if len(kinds) == 0 {
			continue
		}
		for _, operationKind := range kinds {
			operations = append(operations, Operation{
				Kind: operationKind, CallKind: call.Kind, Caller: call.Caller, Target: call.Target, Resolution: call.Resolution,
				File: call.File, Line: call.Line, Column: call.Column, Package: packagePath, Symbol: symbol,
				Destination: call.Destination, DestinationResolution: call.DestinationResolution,
				RequestMethod: call.RequestMethod, RequestPath: call.RequestPath, RequestScheme: call.RequestScheme,
				RequestSchemeResolution: call.RequestSchemeResolution, RequestResolution: call.RequestResolution,
				RequestTimeoutNanos: call.RequestTimeoutNanos, RequestTimeoutResolution: call.RequestTimeoutResolution,
				DatabaseTimeoutNanos: call.DatabaseTimeoutNanos, DatabaseTimeoutResolution: call.DatabaseTimeoutResolution,
				CancellationResolution: call.CancellationResolution,
				RetryCallback:          call.RetryCallback, RetryCallbackResolution: call.RetryCallbackResolution,
				RetryLimitResolution:   call.RetryLimitResolution,
				CircuitBreakerCallback: call.CircuitBreakerCallback, CircuitBreakerCallbackResolution: call.CircuitBreakerCallbackResolution,
				DurationNanos: call.DurationNanos, DurationResolution: call.DurationResolution,
				SSAOperationID: call.SSAOperationID, SSAReceiverValueID: call.SSAReceiverValueID, SSAReceiverType: call.SSAReceiverType,
				LockMode:      lockMode(packagePath, symbol),
				DatabaseTable: table, DatabaseTableResolution: tableResolution,
				DatabaseQueryValueID: call.DatabaseQueryValueID, DatabaseQueryResolution: queryResolution,
			})
		}
	}
	sort.Slice(operations, func(i, j int) bool {
		left, right := operations[i], operations[j]
		if left.File != right.File {
			return left.File < right.File
		}
		if left.Line != right.Line {
			return left.Line < right.Line
		}
		if left.Column != right.Column {
			return left.Column < right.Column
		}
		return left.Kind < right.Kind
	})
	return operations
}

func isPotentialProcessTermination(call goanalyzer.Call, symbol string) bool {
	return call.Kind == "interface" && (symbol == "Exit" || symbol == "Abort") && strings.Contains(strings.ToLower(call.Interface), "process")
}

func databaseTable(query string) (string, string) {
	if query == "" {
		return "", "unknown"
	}
	trimmed := strings.TrimSpace(query)
	lower := strings.ToLower(trimmed)
	marker := ""
	switch {
	case strings.HasPrefix(lower, "select "):
		marker = " from "
	case strings.HasPrefix(lower, "update "):
		marker = "update "
	case strings.HasPrefix(lower, "insert "), strings.HasPrefix(lower, "replace "):
		marker = " into "
	case strings.HasPrefix(lower, "delete "):
		marker = " from "
	case strings.HasPrefix(lower, "create "), strings.HasPrefix(lower, "alter "), strings.HasPrefix(lower, "drop "):
		marker = " table "
	default:
		return "", "unsupported"
	}
	index := strings.Index(lower, marker)
	if marker == "update " {
		index = 0
	}
	if index < 0 {
		return "", "unsupported"
	}
	rest := strings.TrimSpace(trimmed[index+len(marker):])
	if rest == "" || strings.HasPrefix(rest, "(") {
		return "", "unsupported"
	}
	end := strings.IndexAny(rest, " \t\r\n,;(")
	if end >= 0 {
		rest = rest[:end]
	}
	rest = strings.Trim(rest, "`\"[]")
	if rest == "" {
		return "", "unsupported"
	}
	parts := strings.Split(rest, ".")
	return strings.Trim(parts[len(parts)-1], "`\"[]"), "exact"
}

func lockMode(packagePath, symbol string) string {
	if packagePath != "sync" {
		return ""
	}
	switch symbol {
	case "RLock", "RUnlock":
		return "read"
	case "Lock", "Unlock":
		return "write"
	default:
		return ""
	}
}

func acquiresResource(packagePath, symbol string) bool {
	switch packagePath {
	case "database/sql":
		return symbol == "Open" || symbol == "OpenDB" || strings.HasPrefix(symbol, "Query") || strings.HasPrefix(symbol, "QueryRow") || symbol == "Begin" || symbol == "BeginTx"
	case "github.com/jmoiron/sqlx":
		return strings.HasPrefix(symbol, "Query") || strings.HasPrefix(symbol, "QueryRow") || symbol == "Beginx" || symbol == "BeginTxx"
	case "gorm.io/gorm":
		return symbol == "Begin"
	case "os":
		return symbol == "Open" || symbol == "Create" || symbol == "OpenFile"
	case "net":
		return strings.HasPrefix(symbol, "Dial") || strings.HasPrefix(symbol, "Listen")
	case "net/http":
		return symbol == "Do" || symbol == "Get" || symbol == "Head" || symbol == "Post" || symbol == "PostForm"
	default:
		return false
	}
}

func splitTarget(target string) (string, string) {
	index := strings.LastIndexByte(target, '.')
	if index <= 0 || index == len(target)-1 {
		return "", ""
	}
	packagePath, symbol := target[:index], target[index+1:]
	if strings.HasPrefix(packagePath, "net/http.(*") {
		packagePath = "net/http"
	}
	if strings.HasPrefix(packagePath, "github.com/redis/go-redis/v9.(*") ||
		strings.HasPrefix(packagePath, "*github.com/redis/go-redis/v9.") {
		packagePath = "github.com/redis/go-redis/v9"
	}
	if strings.HasPrefix(packagePath, "crypto/cipher.(*") {
		packagePath = "crypto/cipher"
	}
	if strings.HasPrefix(packagePath, "crypto/aes.(*") {
		packagePath = "crypto/aes"
	}
	if strings.HasPrefix(packagePath, "github.com/sony/gobreaker") {
		if receiver := strings.Index(packagePath, ".(*CircuitBreaker"); receiver >= 0 {
			packagePath = packagePath[:receiver]
		}
	}
	if packagePath == "crypto/cipher.AEAD" {
		packagePath = "crypto/cipher"
	}
	return packagePath, symbol
}

func isAEADSealCall(call goanalyzer.Call, packagePath, symbol string) bool {
	if symbol != "Seal" {
		return false
	}
	if packagePath == "crypto/aes" {
		return call.Resolution == "external"
	}
	return packagePath == "crypto/cipher" &&
		(call.Resolution == "external" || call.Resolution == "possible" && call.Interface == "AEAD")
}

func classify(packagePath, symbol string) string {
	switch packagePath {
	case "builtin":
		if symbol == "panic" {
			return "reliability.panic"
		}
	case "github.com/avast/retry-go", "github.com/avast/retry-go/v4", "github.com/avast/retry-go/v5":
		if symbol == "Do" || symbol == "DoWithData" {
			return "retry.boundary"
		}
	case "github.com/cenkalti/backoff", "github.com/cenkalti/backoff/v4":
		if symbol == "Retry" || symbol == "RetryNotify" {
			return "retry.boundary"
		}
	case "github.com/cenkalti/backoff/v5":
		if symbol == "Retry" {
			return "retry.boundary"
		}
	case "github.com/sony/gobreaker", "github.com/sony/gobreaker/v2":
		if symbol == "Execute" {
			return "reliability.circuit_breaker"
		}
	case "context":
		if symbol == "CancelFunc" {
			return "reliability.timeout.cancel"
		}
		if symbol == "WithTimeout" || symbol == "WithTimeoutCause" {
			return "reliability.timeout"
		}
	case "crypto/cipher", "crypto/aes":
		if symbol == "Seal" {
			return "data.encrypt"
		}
	case "database/sql":
		switch {
		case strings.HasPrefix(symbol, "Query"), strings.HasPrefix(symbol, "QueryRow"):
			return "database.read"
		case strings.HasPrefix(symbol, "Exec"):
			return "database.write"
		case symbol == "Close":
			return "resource.release"
		case symbol == "Begin", symbol == "BeginTx":
			return "transaction.begin"
		case symbol == "Commit":
			return "transaction.commit"
		case symbol == "Rollback":
			return "transaction.rollback"
		}
	case "github.com/jmoiron/sqlx":
		switch {
		case strings.HasPrefix(symbol, "Query"), strings.HasPrefix(symbol, "QueryRow"), symbol == "Get", symbol == "GetContext", symbol == "Select", symbol == "SelectContext":
			return "database.read"
		case strings.HasPrefix(symbol, "Exec"), strings.HasPrefix(symbol, "NamedExec"):
			return "database.write"
		case symbol == "Close":
			return "resource.release"
		case symbol == "Beginx", symbol == "BeginTxx":
			return "transaction.begin"
		case symbol == "Commit":
			return "transaction.commit"
		case symbol == "Rollback":
			return "transaction.rollback"
		}
	case "gorm.io/gorm":
		switch symbol {
		case "Find", "First", "Last", "Take", "Scan", "Pluck", "Count":
			return "database.read"
		case "Create", "Save", "Updates", "Update", "UpdateColumn", "UpdateColumns", "Delete", "Exec":
			return "database.write"
		case "Close":
			return "resource.release"
		case "Begin":
			return "transaction.begin"
		case "Commit":
			return "transaction.commit"
		case "Rollback":
			return "transaction.rollback"
		}
	case "github.com/redis/go-redis/v9":
		switch symbol {
		case "Get", "MGet", "HGet", "HGetAll", "SMembers", "Exists":
			return "cache.read"
		case "Set", "MSet", "HSet", "SAdd", "Del", "Delete", "Expire":
			return "cache.write"
		case "Close":
			return "resource.release"
		}
	case "net/http":
		switch symbol {
		case "Get", "Head", "Post", "PostForm", "Do", "NewRequest", "NewRequestWithContext":
			return "network.request"
		}
	case "net":
		switch symbol {
		case "Dial", "DialTimeout", "DialTCP", "DialUDP", "DialUnix":
			return "network.connect"
		case "Listen", "ListenPacket", "ListenTCP", "ListenUDP", "ListenUnix":
			return "network.listen"
		}
	case "os":
		switch symbol {
		case "Exit":
			return "reliability.panic"
		case "Open", "ReadFile":
			return "file.read"
		case "Create", "WriteFile":
			return "file.write"
		case "Remove", "RemoveAll":
			return "file.delete"
		case "Close":
			return "resource.release"
		}
	case "io":
		if symbol == "Close" {
			return "resource.release"
		}
	case "log", "log/slog":
		switch symbol {
		case "Print", "Printf", "Println", "Fatal", "Fatalf", "Fatalln", "Panic", "Panicf", "Panicln", "Debug", "Info", "Warn", "Error":
			return "log.write"
		}
	case "os/exec":
		if symbol == "Command" || symbol == "CommandContext" {
			return "process.exec"
		}
	case "sync":
		switch symbol {
		case "Lock", "RLock":
			return "lock.acquire"
		case "Unlock", "RUnlock":
			return "lock.release"
		}
	}
	return ""
}

func isPanicCall(packagePath, symbol string) bool {
	if packagePath == "log" {
		switch symbol {
		case "Fatal", "Fatalf", "Fatalln", "Panic", "Panicf", "Panicln":
			return true
		}
	}
	return false
}
