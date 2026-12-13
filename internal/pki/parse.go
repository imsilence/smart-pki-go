package pki

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
)

var namePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// ValidateName 检查中间 CA、证书和 CSR 的名称：小写字母、数字、连字符，以字母或数字开头和结尾；root 保留给根 CA。
func ValidateName(name string) error {
	if name == "root" {
		return errors.New("名称 root 保留给根 CA，不能使用")
	}
	if !namePattern.MatchString(name) {
		return fmt.Errorf("名称 %q 不合法：只能包含小写字母、数字和连字符，且以字母或数字开头和结尾", name)
	}
	return nil
}

// ParseCARef 校验 CA 引用（"." 或以 / 分隔的中间 CA 路径）并返回各级名称。
func ParseCARef(ref string) ([]string, error) {
	if ref == "." {
		return nil, nil
	}
	parts := strings.Split(strings.Trim(ref, "/"), "/")
	for _, p := range parts {
		if err := ValidateName(p); err != nil {
			return nil, fmt.Errorf("CA 引用 %q 不合法：%v", ref, err)
		}
	}
	return parts, nil
}

// ParseCertRef 把证书引用拆成签发者的 CA 路径和证书名称。
// 只写名称时返回的路径为 nil，表示需要按名称查找签发者。
func ParseCertRef(ref string) (caPath []string, name string, err error) {
	ref = strings.Trim(ref, "/")
	if strings.Contains(ref, ".") {
		return nil, "", fmt.Errorf("证书引用 %q 不合法：由根 CA 签发的证书直接写名称", ref)
	}
	parts := strings.Split(ref, "/")
	if err := ValidateName(parts[len(parts)-1]); err != nil {
		return nil, "", fmt.Errorf("证书引用 %q 不合法：%v", ref, err)
	}
	if len(parts) == 1 {
		return nil, parts[0], nil
	}
	caPath, err = ParseCARef(strings.Join(parts[:len(parts)-1], "/"))
	if err != nil {
		return nil, "", fmt.Errorf("证书引用 %q 不合法：%v", ref, err)
	}
	return caPath, parts[len(parts)-1], nil
}

// ParseSANs 解析 --san 的取值：dns:<name>（前缀可省略）、ip:<addr>、email:<addr>、uri:<uri>。
func ParseSANs(sans []string) (dns []string, ips []net.IP, emails []string, uris []*url.URL, err error) {
	for _, san := range sans {
		kind, value := san, san
		if prefix, rest, found := strings.Cut(san, ":"); found {
			kind, value = strings.ToLower(prefix), rest
		}
		switch kind {
		case "dns":
			if value == "" {
				return nil, nil, nil, nil, fmt.Errorf("SAN %q 缺少域名", san)
			}
			dns = append(dns, value)
		case "ip":
			ip := net.ParseIP(value)
			if ip == nil {
				return nil, nil, nil, nil, fmt.Errorf("SAN %q 中的 IP 地址不合法", san)
			}
			ips = append(ips, ip)
		case "email":
			emails = append(emails, value)
		case "uri":
			u, err := url.Parse(value)
			if err != nil || u.Scheme == "" {
				return nil, nil, nil, nil, fmt.Errorf("SAN %q 中的 URI 不合法", san)
			}
			uris = append(uris, u)
		default:
			return nil, nil, nil, nil, fmt.Errorf("SAN %q 不合法：应形如 dns:<域名>、ip:<地址>、email:<邮箱>、uri:<URI>", san)
		}
	}
	return dns, ips, emails, uris, nil
}

// ParseEKUs 解析 --eku 的取值：server、client。
func ParseEKUs(values []string) ([]x509.ExtKeyUsage, error) {
	var ekus []x509.ExtKeyUsage
	for _, v := range values {
		switch strings.ToLower(v) {
		case "server":
			ekus = append(ekus, x509.ExtKeyUsageServerAuth)
		case "client":
			ekus = append(ekus, x509.ExtKeyUsageClientAuth)
		default:
			return nil, fmt.Errorf("不支持的扩展密钥用途 %q，可选 server、client", v)
		}
	}
	return ekus, nil
}

// EKUsForPurpose 返回 --purpose 对应的扩展密钥用途。
func EKUsForPurpose(purpose string) ([]x509.ExtKeyUsage, error) {
	if purpose == "" {
		return nil, nil
	}
	return ParseEKUs([]string{purpose})
}

// DescribeEKUs 返回扩展密钥用途的名称，多个用 "+" 连接；没有时返回 "-"。
func DescribeEKUs(ekus []x509.ExtKeyUsage) string {
	names := map[x509.ExtKeyUsage]string{
		x509.ExtKeyUsageServerAuth:      "server",
		x509.ExtKeyUsageClientAuth:      "client",
		x509.ExtKeyUsageCodeSigning:     "code-signing",
		x509.ExtKeyUsageEmailProtection: "email-protection",
		x509.ExtKeyUsageTimeStamping:    "time-stamping",
		x509.ExtKeyUsageAny:             "any",
	}
	var out []string
	for _, eku := range ekus {
		if name, ok := names[eku]; ok {
			out = append(out, name)
		} else {
			out = append(out, fmt.Sprintf("unknown(%d)", eku))
		}
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, "+")
}
