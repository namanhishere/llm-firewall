package sandbox

import (
	"encoding/json"
	"testing"
)

func TestProfileBasic(t *testing.T) {
	profile := NewBasicProfile()

	if profile.Type != ProfileBasic {
		t.Errorf("NewBasicProfile().Type = %v, want %v", profile.Type, ProfileBasic)
	}

	if profile.Name != "basic" {
		t.Errorf("NewBasicProfile().Name = %v, want basic", profile.Name)
	}

	// Verify no network access
	if profile.IsNetworkAllowed() {
		t.Error("Basic profile should not allow network access")
	}

	// Verify resource limits
	if profile.Resources.MaxMemoryMB != 512 {
		t.Errorf("Basic profile MaxMemoryMB = %d, want 512", profile.Resources.MaxMemoryMB)
	}

	if profile.Resources.MaxCPUPercent != 50 {
		t.Errorf("Basic profile MaxCPUPercent = %d, want 50", profile.Resources.MaxCPUPercent)
	}

	// Verify /tmp is writable
	if !profile.IsPathWritable("/tmp") {
		t.Error("/tmp should be writable in basic profile")
	}

	// Verify /etc is blocked
	if !profile.IsPathBlocked("/etc") {
		t.Error("/etc should be blocked in basic profile")
	}
}

func TestProfileContainer(t *testing.T) {
	profile := NewContainerProfile()

	if profile.Type != ProfileContainer {
		t.Errorf("NewContainerProfile().Type = %v, want %v", profile.Type, ProfileContainer)
	}

	if profile.Name != "container" {
		t.Errorf("NewContainerProfile().Name = %v, want container", profile.Name)
	}

	// Verify no network access
	if profile.IsNetworkAllowed() {
		t.Error("Container profile should not allow network access")
	}

	// Verify seccomp syscalls are defined
	if len(profile.Seccomp.Allowed) == 0 {
		t.Error("Container profile should have allowed syscalls")
	}
}

func TestProfileSeccomp(t *testing.T) {
	profile := NewSeccompProfile()

	if profile.Type != ProfileSeccomp {
		t.Errorf("NewSeccompProfile().Type = %v, want %v", profile.Type, ProfileSeccomp)
	}

	if profile.Name != "seccomp" {
		t.Errorf("NewSeccompProfile().Name = %v, want seccomp", profile.Name)
	}

	// Verify seccomp syscalls are defined
	if len(profile.Seccomp.Allowed) == 0 {
		t.Error("Seccomp profile should have allowed syscalls")
	}

	if len(profile.Seccomp.Denied) == 0 {
		t.Error("Seccomp profile should have denied syscalls")
	}

	// Verify mount syscall is denied
	found := false
	for _, syscall := range profile.Seccomp.Denied {
		if syscall == "mount" {
			found = true
			break
		}
	}
	if !found {
		t.Error("mount syscall should be denied in seccomp profile")
	}
}

func TestProfile_Validate(t *testing.T) {
	tests := []struct {
		name    string
		profile *Profile
		wantErr bool
	}{
		{
			name:    "valid basic profile",
			profile: NewBasicProfile(),
			wantErr: false,
		},
		{
			name:    "missing name",
			profile: &Profile{Name: "", Resources: ResourceLimits{MaxMemoryMB: 100, MaxDurationSeconds: 60, MaxProcesses: 5}},
			wantErr: true,
		},
		{
			name:    "invalid CPU percentage",
			profile: &Profile{Name: "test", Resources: ResourceLimits{MaxCPUPercent: 150, MaxMemoryMB: 100, MaxDurationSeconds: 60, MaxProcesses: 5}},
			wantErr: true,
		},
		{
			name:    "invalid memory limit",
			profile: &Profile{Name: "test", Resources: ResourceLimits{MaxMemoryMB: 0, MaxDurationSeconds: 60, MaxProcesses: 5}},
			wantErr: true,
		},
		{
			name:    "invalid duration",
			profile: &Profile{Name: "test", Resources: ResourceLimits{MaxMemoryMB: 100, MaxDurationSeconds: 0, MaxProcesses: 5}},
			wantErr: true,
		},
		{
			name:    "invalid process limit",
			profile: &Profile{Name: "test", Resources: ResourceLimits{MaxMemoryMB: 100, MaxDurationSeconds: 60, MaxProcesses: 0}},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.profile.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Profile.Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestProfile_MaxDuration(t *testing.T) {
	profile := NewBasicProfile()

	duration := profile.MaxDuration()
	expected := 300 // 5 minutes in seconds

	if int(duration.Seconds()) != expected {
		t.Errorf("Profile.MaxDuration() = %v, want %v seconds", duration, expected)
	}
}

func TestProfile_GenerateDockerArgs(t *testing.T) {
	t.Run("basic profile returns nil", func(t *testing.T) {
		profile := NewBasicProfile()
		if profile.GenerateDockerArgs() != nil {
			t.Error("Basic profile should not generate Docker args")
		}
	})

	t.Run("container profile generates args", func(t *testing.T) {
		profile := NewContainerProfile()
		args := profile.GenerateDockerArgs()
		if args == nil {
			t.Error("Container profile should generate Docker args")
		}

		// Check for key flags
		found := map[string]bool{}
		for _, arg := range args {
			found[arg] = true
		}

		if !found["--network"] || found["none"] == false {
			t.Error("Docker args should include --network none")
		}
		if !found["--memory"] {
			t.Error("Docker args should include --memory")
		}
		if !found["--cpus"] {
			t.Error("Docker args should include --cpus")
		}
		if !found["--cap-drop=ALL"] {
			t.Error("Docker args should include --cap-drop=ALL")
		}
	})
}

func TestProfile_GenerateSeccompProfile(t *testing.T) {
	t.Run("basic profile returns nil", func(t *testing.T) {
		profile := NewBasicProfile()
		if profile.GenerateSeccompProfile() != nil {
			t.Error("Basic profile should not generate seccomp profile")
		}
	})

	t.Run("seccomp profile generates valid JSON", func(t *testing.T) {
		profile := NewSeccompProfile()
		seccomp := profile.GenerateSeccompProfile()
		if seccomp == nil {
			t.Error("Seccomp profile should generate seccomp profile")
		}

		// Verify structure
		if seccomp["defaultAction"] != "SCMP_ACT_ERRNO" {
			t.Errorf("defaultAction = %v, want SCMP_ACT_ERRNO", seccomp["defaultAction"])
		}

		// Verify it can be marshaled to JSON
		_, err := json.Marshal(seccomp)
		if err != nil {
			t.Errorf("Failed to marshal seccomp profile: %v", err)
		}
	})
}

func TestProfile_IsPathWritable(t *testing.T) {
	profile := NewBasicProfile()

	tests := []struct {
		path     string
		expected bool
	}{
		{"/tmp", true},
		{"/var/tmp", true},
		{"/home", false},
		{"/etc", false},
		{"/", false},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			if profile.IsPathWritable(tt.path) != tt.expected {
				t.Errorf("IsPathWritable(%q) = %v, want %v", tt.path, profile.IsPathWritable(tt.path), tt.expected)
			}
		})
	}
}

func TestProfile_IsPathBlocked(t *testing.T) {
	profile := NewBasicProfile()

	tests := []struct {
		path     string
		expected bool
	}{
		{"/etc", true},
		{"/etc/passwd", true},
		{"/etc/shadow", true},
		{"/etc/", true},
		{"/tmp", false},
		{"/var/tmp", false},
		{"/home/user", false},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			if profile.IsPathBlocked(tt.path) != tt.expected {
				t.Errorf("IsPathBlocked(%q) = %v, want %v", tt.path, profile.IsPathBlocked(tt.path), tt.expected)
			}
		})
	}
}

func TestDefaultProfiles(t *testing.T) {
	profiles := DefaultProfiles()

	if len(profiles) != 3 {
		t.Errorf("DefaultProfiles() returned %d profiles, want 3", len(profiles))
	}

	if profiles[ProfileBasic] == nil {
		t.Error("DefaultProfiles() should include basic profile")
	}
	if profiles[ProfileContainer] == nil {
		t.Error("DefaultProfiles() should include container profile")
	}
	if profiles[ProfileSeccomp] == nil {
		t.Error("DefaultProfiles() should include seccomp profile")
	}
}

func TestGetProfile(t *testing.T) {
	tests := []struct {
		profileType ProfileType
		expectedNil bool
	}{
		{ProfileBasic, false},
		{ProfileContainer, false},
		{ProfileSeccomp, false},
		{ProfileType("unknown"), true},
	}

	for _, tt := range tests {
		t.Run(string(tt.profileType), func(t *testing.T) {
			profile := GetProfile(tt.profileType)
			if tt.expectedNil && profile != nil {
				t.Errorf("GetProfile(%q) = %v, want nil", tt.profileType, profile)
			}
			if !tt.expectedNil && profile == nil {
				t.Errorf("GetProfile(%q) = nil, want profile", tt.profileType)
			}
		})
	}
}

func TestGetProfileByName(t *testing.T) {
	tests := []struct {
		name       string
		expectedNil bool
	}{
		{"basic", false},
		{"container", false},
		{"seccomp", false},
		{"unknown", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profile := GetProfileByName(tt.name)
			if tt.expectedNil && profile != nil {
				t.Errorf("GetProfileByName(%q) = %v, want nil", tt.name, profile)
			}
			if !tt.expectedNil && profile == nil {
				t.Errorf("GetProfileByName(%q) = nil, want profile", tt.name)
			}
		})
	}
}

func TestHasPathPrefix(t *testing.T) {
	tests := []struct {
		path     string
		prefix   string
		expected bool
	}{
		{"/etc/passwd", "/etc", true},
		{"/etc/", "/etc", true},
		{"/etc/shadow", "/etc/shadow", true},
		{"/usr/bin/ls", "/etc", false},
		{"/tmp", "/tmp", true},
		{"/tmp/file", "/tmp", true},
		{"/tmpx", "/tmp", false},
	}

	for _, tt := range tests {
		t.Run(tt.path+"_"+tt.prefix, func(t *testing.T) {
			if hasPathPrefix(tt.path, tt.prefix) != tt.expected {
				t.Errorf("hasPathPrefix(%q, %q) = %v, want %v", tt.path, tt.prefix, hasPathPrefix(tt.path, tt.prefix), tt.expected)
			}
		})
	}
}

func TestProfileTypes(t *testing.T) {
	// Verify profile type constants
	if ProfileBasic != "basic" {
		t.Errorf("ProfileBasic = %q, want 'basic'", ProfileBasic)
	}
	if ProfileContainer != "container" {
		t.Errorf("ProfileContainer = %q, want 'container'", ProfileContainer)
	}
	if ProfileSeccomp != "seccomp" {
		t.Errorf("ProfileSeccomp = %q, want 'seccomp'", ProfileSeccomp)
	}
}