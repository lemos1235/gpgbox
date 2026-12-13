// Package version 提供应用的版本信息。
//
// 发布时由 release workflow 根据 git tag 通过
// -ldflags "-X gpgbox/pkg/version.Full=1.0.0" 注入到二进制中。
package version

// Full 完整版本号；未经 ldflags 注入时为 dev。
var Full = "dev"
