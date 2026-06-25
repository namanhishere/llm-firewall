// Package sandbox provides sandbox policy evaluation and execution profiles
// for gateway-exec integration.
package sandbox

import (
	"fmt"
	"time"
)

// ProfileType defines the type of sandbox profile.
type ProfileType string

const (
	// ProfileBasic provides minimal isolation without container runtime.
	// No network access, limited filesystem writes to /tmp.
	ProfileBasic ProfileType = "basic"
	// ProfileContainer provides Docker-based isolation with full resource limits.
	ProfileContainer ProfileType = "container"
	// ProfileSeccomp provides syscall filtering using seccomp without containers.
	ProfileSeccomp ProfileType = "seccomp"
)

// ResourceLimits defines resource constraints for sandbox execution.
type ResourceLimits struct {
	// MaxCPUPercent is the maximum CPU usage as a percentage (0-100).
	MaxCPUPercent int
	// MaxMemoryMB is the maximum memory usage in megabytes.
	MaxMemoryMB int64
	// MaxDiskMB is the maximum disk usage in megabytes.
	MaxDiskMB int64
	// MaxDurationSeconds is the maximum execution time in seconds.
	MaxDurationSeconds int
	// MaxProcesses is the maximum number of processes allowed.
	MaxProcesses int
}

// FilesystemRestrictions defines filesystem access restrictions.
type FilesystemRestrictions struct {
	// AllowedPaths are paths that can be read.
	AllowedPaths []string
	// AllowedWritePaths are paths that can be written (subset of AllowedPaths).
	AllowedWritePaths []string
	// BlockedPaths are paths that cannot be accessed.
	BlockedPaths []string
	// ReadonlyPaths are paths that can be read but not written.
	ReadonlyPaths []string
}

// NetworkRestrictions defines network access restrictions.
type NetworkRestrictions struct {
	// AllowNetwork controls whether network access is allowed.
	AllowNetwork bool
	// AllowedHosts are allowed destination hosts (empty = all allowed if network enabled).
	AllowedHosts []string
	// AllowedPorts are allowed destination ports (empty = all allowed if network enabled).
	AllowedPorts []string
	// BlockedPorts are ports that are always blocked.
	BlockedPorts []string
}

// SeccompSyscalls defines allowed syscalls for seccomp profile.
type SeccompSyscalls struct {
	// Allowed are syscalls that are allowed.
	Allowed []string
	// Denied are syscalls that are denied (takes precedence).
	Denied []string
}

// Profile defines a sandbox execution profile with resource limits and restrictions.
type Profile struct {
	// Name is the profile name.
	Name string
	// Type is the profile type (basic, container, seccomp).
	Type ProfileType
	// Description explains the security posture of this profile.
	Description string

	// Resource limits
	Resources ResourceLimits

	// Filesystem restrictions
	Filesystem FilesystemRestrictions

	// Network restrictions
	Network NetworkRestrictions

	// Seccomp configuration (for ProfileSeccomp type)
	Seccomp SeccompSyscalls

	// Environment variables to unset before execution
	UnsetEnv []string

	// Working directory (empty = inherit current)
	WorkingDir string
}

// NewBasicProfile returns a profile with minimal isolation suitable for
// environments without Docker/container runtime.
//
// Restrictions:
// - No network access
// - Filesystem writes limited to /tmp and /var/tmp
// - CPU limit: 50%
// - Memory limit: 512MB
// - Disk limit: 100MB
// - Max duration: 5 minutes
// - Max processes: 10
//
// Example Docker run flags for equivalent isolation (when Docker is available):
//
//	docker run --rm \
//	  --network none \
//	  --read-only \
//	  --tmpfs /tmp:rw,noexec,nosuid,size=100m \
//	  --tmpfs /var/tmp:rw,noexec,nosuid,size=100m \
//	  --memory=512m \
//	  --cpus=0.5 \
//	  --pids-limit=10 \
//	  --user=$(id -u):$(id -g) \
//	  alpine:latest
func NewBasicProfile() *Profile {
	return &Profile{
		Name:        "basic",
		Type:        ProfileBasic,
		Description: "Minimal isolation without container runtime. No network, limited filesystem writes to /tmp.",
		Resources: ResourceLimits{
			MaxCPUPercent:       50,
			MaxMemoryMB:         512,
			MaxDiskMB:           100,
			MaxDurationSeconds:  300,
			MaxProcesses:        10,
		},
		Filesystem: FilesystemRestrictions{
			AllowedPaths:     []string{"/tmp", "/var/tmp", "/proc/self"},
			AllowedWritePaths: []string{"/tmp", "/var/tmp"},
			BlockedPaths: []string{
				"/etc",
				"/boot",
				"/sys",
				"/proc/1",
				"/proc/sys",
				"/root",
				"~/.ssh",
				"~/.aws",
				"~/.config",
				"~/.kube",
				"~/.gcloud",
			},
			ReadonlyPaths: []string{"/usr", "/bin", "/lib", "/lib64", "/opt"},
		},
		Network: NetworkRestrictions{
			AllowNetwork: false,
		},
		UnsetEnv: []string{
			"HOME",
			"USER",
			"LOGNAME",
			"SHELL",
			"PATH",
		},
		WorkingDir: "/tmp",
	}
}

// NewContainerProfile returns a profile for Docker-based container isolation.
// This provides stronger security through Linux namespaces and cgroups.
//
// Containerized Execution Guidance:
//
// 1. Docker run flags for isolation:
//
//	docker run --rm \
//	  --network none \
//	  --read-only \
//	  --tmpfs /tmp:rw,noexec,nosuid,size=100m \
//	  --tmpfs /var/tmp:rw,noexec,nosuid,size=100m \
//	  --memory=512m \
//	  --cpus=0.5 \
//	  --cpuset-cpus="0" \
//	  --pids-limit=10 \
//	  --user=$(id -u):$(id -g) \
//	  --group-add=$(getent group docker | cut -d: -f3) \
//	  --cap-drop=ALL \
//	  --security-opt=no-new-privileges \
//	  --readonly-rootfs \
//	  --volume /tmp:/tmp:rw,noexec,nosuid \
//	  alpine:latest \
//	  /bin/sh -c "command"
//
// 2. Resource limits (CPU, memory, disk):
//   - CPU: --cpus=0.5 (50% of one CPU)
//   - Memory: --memory=512m (hard limit)
//   - Disk: Use tmpfs with size limit
//   - Processes: --pids-limit=10
//
// 3. Security options:
//   - --cap-drop=ALL (drop all capabilities)
//   - --security-opt=no-new-privileges (prevent privilege escalation)
//   - --readonly-rootfs (make root filesystem read-only)
//   - --network=none (no network access)
//
// 4. Filesystem isolation:
//   - --read-only (make rootfs read-only)
//   - --tmpfs /tmp (writable /tmp in memory)
//   - Mount specific volumes as needed
func NewContainerProfile() *Profile {
	return &Profile{
		Name:        "container",
		Type:        ProfileContainer,
		Description: "Docker-based isolation with full resource limits and namespace isolation.",
		Resources: ResourceLimits{
			MaxCPUPercent:       50,
			MaxMemoryMB:         512,
			MaxDiskMB:           100,
			MaxDurationSeconds:  300,
			MaxProcesses:        10,
		},
		Filesystem: FilesystemRestrictions{
			AllowedPaths:      []string{"/"},
			AllowedWritePaths: []string{"/tmp", "/var/tmp"},
			BlockedPaths: []string{
				"/etc/shadow",
				"/etc/sudoers",
				"/boot",
				"/sys/kernel",
			},
			ReadonlyPaths: []string{"/etc", "/usr", "/bin", "/lib", "/lib64", "/opt", "/var"},
		},
		Network: NetworkRestrictions{
			AllowNetwork: false,
		},
		Seccomp: SeccompSyscalls{
			Allowed: []string{
				"read", "write", "close", "brk", "execve", "exit", "wait4",
				"mmap", "mprotect", "munmap", "rt_sigaction", "rt_sigprocmask",
				"rt_sigreturn", "ioctl", "access", "pipe", "readlink", "sysinfo",
				"readdir", "getdents64", "lseek", "madvise", "dup", "dup3",
				"getpid", "socket", "sendto", "recvfrom", "sendmsg", "recvmsg",
				"shutdown", "bind", "listen", "accept4", "getcwd", "chdir",
				"fchmod", "fchown", "fcntl", "ftruncate", "getdents", "getpeername",
				"getsockname", "getsockopt", "select", "set_robust_list", "getpriority",
				"setpriority", "timerfd_create", "eventfd2", "epoll_create1",
				"inotify_init1", "inotify_add_watch", "inotify_rm_watch",
			},
		},
		UnsetEnv: []string{
			"HOME",
			"USER",
			"LOGNAME",
			"SHELL",
		},
		WorkingDir: "/tmp",
	}
}

// NewSeccompProfile returns a profile using seccomp syscall filtering
// without container runtime. This provides syscall-level restrictions
// while running directly on the host.
//
// Seccomp Whitelist Example (seccomp profile.json):
//
//	{
//	  "defaultAction": "SCMP_ACT_ERRNO",
//	  "architectures": ["SCMP_ARCH_X86_64"],
//	  "syscalls": [
//	    {"names": ["read", "write", "close", "exit"], "action": "SCMP_ACT_ALLOW"},
//	    {"names": ["execve"], "action": "SCMP_ACT_ALLOW"},
//	    {"names": ["mmap", "mprotect", "munmap"], "action": "SCMP_ACT_ALLOW"},
//	    {"names": ["socket", "bind", "listen", "accept"], "action": "SCMP_ACT_ERRNO"}
//	  ]
//	}
//
// Apply with: runsc run --seccomp profile.json container
// Or directly: seccomp-tools load ./profile.json --target=exec
func NewSeccompProfile() *Profile {
	return &Profile{
		Name:        "seccomp",
		Type:        ProfileSeccomp,
		Description: "Seccomp syscall filtering without container runtime. Provides syscall-level restrictions.",
		Resources: ResourceLimits{
			MaxCPUPercent:       50,
			MaxMemoryMB:         512,
			MaxDiskMB:           100,
			MaxDurationSeconds:  300,
			MaxProcesses:        10,
		},
		Filesystem: FilesystemRestrictions{
			AllowedPaths:      []string{"/tmp", "/var/tmp", "/proc/self"},
			AllowedWritePaths: []string{"/tmp", "/var/tmp"},
			BlockedPaths: []string{
				"/etc",
				"/boot",
				"/sys",
				"/proc/1",
				"/proc/sys",
				"/root",
				"~/.ssh",
				"~/.aws",
				"~/.config",
				"~/.kube",
				"~/.gcloud",
			},
			ReadonlyPaths: []string{"/usr", "/bin", "/lib", "/lib64", "/opt"},
		},
		Network: NetworkRestrictions{
			AllowNetwork: false,
		},
		Seccomp: SeccompSyscalls{
			Allowed: []string{
				// File operations
				"read", "write", "open", "openat", "close", "lseek",
				"readv", "writev", "pread64", "pwrite64", "readlink",
				"fstat", "newfstatat", "ftruncate", "truncate",
				"chmod", "fchmod", "chown", "fchown", "lchown",
				"unlink", "unlinkat", "rename", "renameat", "mkdir",
				"rmdir", "readdir", "getdents64", "access", "euidaccess",
				"link", "symlink", "dup", "dup2", "dup3",
				// Process operations
				"execve", "exit", "exit_group", "wait4", "waitid",
				"fork", "clone", "vfork", "getpid", "getppid",
				"getuid", "getgid", "geteuid", "getegid",
				"getpgrp", "getsid", "setsid", "setpgid",
				"setuid", "setgid", "setreuid", "setregid",
				"capget", "capset", "prctl", "prlimit64",
				// Memory operations
				"mmap", "mprotect", "munmap", "mremap", "madvise",
				"mlock", "munlock", "mlockall", "munlockall",
				// Signal operations
				"rt_sigaction", "rt_sigprocmask", "rt_sigreturn",
				"rt_sigpending", "rt_sigsuspend", "kill",
				"tkill", "tgkill", "sigaltstack",
				// IPC operations
				"pipe", "pipe2", "eventfd2", "inotify_init1",
				"inotify_add_watch", "inotify_rm_watch",
				// System operations
				"getcwd", "chdir", "getdents", "sysinfo",
				"times", "getrusage", "getrlimit", "setrlimit",
				"umask", "clock_gettime", "clock_getres",
				"nanosleep", "alarm", "setitimer", "getitimer",
				// Networking (blocked at network level)
				"socket", "bind", "listen", "accept", "connect",
			},
			Denied: []string{
				// Dangerous syscalls always denied
				"mount", "umount2", "umount", "reboot",
				"init_module", "delete_module", "quotactl",
				"syslog", "acct", "settimeofday", "adjtimex",
				"setdomainname", "sethostname", "create_module",
				"_sysctl", "ioperm", "iopl", "ioperm",
				"modify_ldt", "kexec_load", "kexec_file_load",
				"init_module", "finit_module", "delete_module",
				"vm86", "vm86old", "ioperm", "iopl",
				"mbind", "set_mempolicy", "migrate_pages",
				"move_pages", "perf_event_open",
				"lookup_dcookie", "setns", "unshare",
				"sysfs", "_newselect", "flock", "msync",
				"fsync", "fdatasync", "sync_file_range",
				"vmsplice", "splice", "tee", "vhangup",
				"pivot_root", "sync", "ksys_close",
			},
		},
		UnsetEnv: []string{
			"HOME",
			"USER",
			"LOGNAME",
			"SHELL",
			"PATH",
		},
		WorkingDir: "/tmp",
	}
}

// DefaultProfiles returns a map of all available profiles.
func DefaultProfiles() map[ProfileType]*Profile {
	return map[ProfileType]*Profile{
		ProfileBasic:     NewBasicProfile(),
		ProfileContainer: NewContainerProfile(),
		ProfileSeccomp:   NewSeccompProfile(),
	}
}

// GetProfile returns a profile by type, or nil if not found.
func GetProfile(profileType ProfileType) *Profile {
	profiles := DefaultProfiles()
	return profiles[profileType]
}

// Validate checks if the profile configuration is valid.
func (p *Profile) Validate() error {
	if p.Name == "" {
		return fmt.Errorf("profile name is required")
	}
	if p.Resources.MaxCPUPercent < 0 || p.Resources.MaxCPUPercent > 100 {
		return fmt.Errorf("invalid CPU percentage: %d", p.Resources.MaxCPUPercent)
	}
	if p.Resources.MaxMemoryMB <= 0 {
		return fmt.Errorf("invalid memory limit: %dMB", p.Resources.MaxMemoryMB)
	}
	if p.Resources.MaxDurationSeconds <= 0 {
		return fmt.Errorf("invalid duration: %d seconds", p.Resources.MaxDurationSeconds)
	}
	if p.Resources.MaxProcesses <= 0 {
		return fmt.Errorf("invalid process limit: %d", p.Resources.MaxProcesses)
	}
	return nil
}

// MaxDuration returns the maximum execution duration as a time.Duration.
func (p *Profile) MaxDuration() time.Duration {
	return time.Duration(p.Resources.MaxDurationSeconds) * time.Second
}

// GenerateDockerArgs generates Docker run arguments for this profile.
// Returns nil if the profile type is not ProfileContainer.
func (p *Profile) GenerateDockerArgs() []string {
	if p.Type != ProfileContainer {
		return nil
	}

	var args []string

	// No network
	args = append(args, "--network", "none")

	// Read-only rootfs
	args = append(args, "--readonly-rootfs")

	// Memory limit
	args = append(args, "--memory", fmt.Sprintf("%dm", p.Resources.MaxMemoryMB))

	// CPU limit
	if p.Resources.MaxCPUPercent > 0 {
		// Convert percentage to CPU fraction
		cpuLimit := float64(p.Resources.MaxCPUPercent) / 100.0
		args = append(args, "--cpus", fmt.Sprintf("%.2f", cpuLimit))
	}

	// Process limit
	if p.Resources.MaxProcesses > 0 {
		args = append(args, "--pids-limit", fmt.Sprintf("%d", p.Resources.MaxProcesses))
	}

	// Writable /tmp
	args = append(args, "--tmpfs", "/tmp:rw,noexec,nosuid,size=100m")

	// Drop all capabilities
	args = append(args, "--cap-drop=ALL")

	// No new privileges
	args = append(args, "--security-opt=no-new-privileges")

	// User/group (will be overridden at runtime)
	args = append(args, "--user=65534:65534")

	return args
}

// GenerateSeccompProfile generates a seccomp profile JSON for this profile.
// Returns nil if the profile type is not ProfileSeccomp or has no seccomp config.
func (p *Profile) GenerateSeccompProfile() map[string]interface{} {
	if p.Type != ProfileSeccomp && len(p.Seccomp.Allowed) == 0 {
		return nil
	}

	profile := map[string]interface{}{
		"defaultAction": "SCMP_ACT_ERRNO",
		"architectures": []string{"SCMP_ARCH_X86_64"},
		"syscalls":      []map[string]interface{}{},
	}

	// Add allowed syscalls
	for _, name := range p.Seccomp.Allowed {
		profile["syscalls"] = append(profile["syscalls"].([]map[string]interface{}), map[string]interface{}{
			"names":  []string{name},
			"action": "SCMP_ACT_ALLOW",
		})
	}

	// Add denied syscalls
	for _, name := range p.Seccomp.Denied {
		profile["syscalls"] = append(profile["syscalls"].([]map[string]interface{}), map[string]interface{}{
			"names":  []string{name},
			"action": "SCMP_ACT_ERRNO",
		})
	}

	return profile
}

// IsNetworkAllowed returns whether network access is permitted.
func (p *Profile) IsNetworkAllowed() bool {
	return p.Network.AllowNetwork
}

// IsPathWritable returns whether a path can be written to.
func (p *Profile) IsPathWritable(path string) bool {
	for _, allowed := range p.Filesystem.AllowedWritePaths {
		if path == allowed || path == allowed+"/" {
			return true
		}
	}
	return false
}

// IsPathBlocked returns whether a path is blocked.
func (p *Profile) IsPathBlocked(path string) bool {
	for _, blocked := range p.Filesystem.BlockedPaths {
		if path == blocked || path == blocked+"/" || hasPathPrefix(path, blocked) {
			return true
		}
	}
	return false
}

// hasPathPrefix checks if path starts with prefix (handles trailing slashes).
func hasPathPrefix(path, prefix string) bool {
	if len(path) < len(prefix) {
		return false
	}
	if len(path) > len(prefix) && path[len(prefix)] != '/' {
		return false
	}
	return path[:len(prefix)] == prefix
}