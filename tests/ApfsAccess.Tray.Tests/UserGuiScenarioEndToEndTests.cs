using System.Globalization;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ApfsAccess.Core;
using ApfsAccess.Ipc;
using ApfsAccess.Service;
using ApfsAccess.Tray;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace ApfsAccess.Tray.Tests;

/// <summary>
/// Common-user end-to-end GUI scenarios wiring real DashboardForm button, tree, and context-menu
/// interactions through DriveDashboardPresenter and real ApfsMountWorker + AgentControlCommandExecutor.
/// </summary>
public sealed class UserGuiScenarioEndToEndTests
{
    private const string DeviceId = @"\\.\PhysicalDrive92";
    private const string ContainerHex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string AlphaUuid = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private const string BetaUuid = "cccccccccccccccccccccccccccccccc";
    private static readonly long InitialBirthUtc = new DateTime(2026, 11, 1, 0, 0, 0, DateTimeKind.Utc).ToFileTimeUtc();

    private static readonly VolumeInfo Alpha = new(
        DeviceId + "|Alpha", DeviceId, "Alpha", true,
        NativeVolumePath: DeviceId + "|Alpha", SupportsNativeWrite: true, RecoveryIdentity: "rid-Alpha",
        CatalogVolumeId: ApfsTopology.BuildVolumeId(ContainerHex, 101), CatalogContainerUuid: ContainerHex,
        CatalogVolumeObjectId: 101, CatalogDecision: ApfsCapabilityDecision.Writable, CatalogReasons: [],
        CatalogAutoMountAllowed: true, CatalogVolumeUuid: AlphaUuid);

    private static readonly VolumeInfo Beta = new(
        DeviceId + "|Beta", DeviceId, "Beta", true,
        NativeVolumePath: DeviceId + "|Beta", SupportsNativeWrite: true, RecoveryIdentity: "rid-Beta",
        CatalogVolumeId: ApfsTopology.BuildVolumeId(ContainerHex, 102), CatalogContainerUuid: ContainerHex,
        CatalogVolumeObjectId: 102, CatalogDecision: ApfsCapabilityDecision.Writable, CatalogReasons: [],
        CatalogAutoMountAllowed: true, CatalogVolumeUuid: BetaUuid);

    [Fact]
    public async Task UserUnmountsOnlyBetaLeavingAlphaMountedRwThenRemountsBetaViaToolbarAndCardButtons()
    {
        using var harness = new E2EHarness(startMounted: true);
        await harness.Worker.RefreshAsync(false, CancellationToken.None);

        Exception? error = null;
        string? reportText = null;
        var thread = new Thread(() =>
        {
            try
            {
                RunSync(async () =>
                {
                    using var form = harness.CreateBoundDashboard(text => reportText = text);
                    harness.ApplyLatestToForm(form);

                    // Both Alpha (R:\) and Beta (S:\) must be mounted RW initially.
                    Assert.Equal(2, harness.Backend.Mounts.Count);
                    Assert.All(harness.Backend.Mounts, m => Assert.Equal(MountAccessMode.ReadWrite, m.AccessMode));

                    // Select Beta volume node: container unmount MUST stay hidden so user never kills Alpha by mistake.
                    SelectVolumeNode(form, "Beta");
                    Assert.False(IsLocallyVisible(Button(form, "Unmount container")));
                    Assert.False(IsLocallyVisible(Button(form, "Mount container")));
                    Assert.False(IsLocallyVisible(Button(form, "Fix container")));

                    // Dead/image-only buttons must NOT sit permanently grayed out on a physical drive.
                    foreach (var deadLabel in new[]
                    {
                        "Resize image container", "Format image container", "Create image volume",
                        "Delete image volume", "Volume snapshots", "Manage volume",
                    })
                    {
                        Assert.False(IsLocallyVisible(Button(form, deadLabel)), $"Button '{deadLabel}' should be hidden on physical drive.");
                    }

                    // Click "Unmount volume" for Beta -> ONLY Beta unmounts; Alpha stays mounted ReadWrite on R:\.
                    var unmountBeta = Button(form, "Unmount volume");
                    Assert.True(IsLocallyVisible(unmountBeta) && unmountBeta.Enabled);
                    Click(unmountBeta);
                    await WaitUntilAsync(() => harness.Backend.Mounts.Count == 1, TimeSpan.FromSeconds(5));
                    harness.ApplyLatestToForm(form);

                    var remainingAlpha = Assert.Single(harness.Backend.Mounts);
                    Assert.Equal(Alpha.VolumeId, remainingAlpha.VolumeId);
                    Assert.Equal("R:\\", remainingAlpha.MountPoint);
                    Assert.Equal(MountAccessMode.ReadWrite, remainingAlpha.AccessMode);

                    // Re-select Beta (now unmounted): "Mount volume" becomes enabled and card shows "Mount".
                    SelectVolumeNode(form, "Beta");
                    var mountBeta = Button(form, "Mount volume");
                    Assert.True(IsLocallyVisible(mountBeta) && mountBeta.Enabled);
                    Assert.Contains(Controls(form).OfType<Button>(), b => b.Text == "Mount" && IsLocallyVisible(b) && b.Enabled);
                    Click(mountBeta);
                    await WaitUntilAsync(() => harness.Backend.Mounts.Count == 2, TimeSpan.FromSeconds(5));
                    harness.ApplyLatestToForm(form);

                    Assert.Equal([Alpha.VolumeId, Beta.VolumeId], harness.Backend.Mounts.Select(m => m.VolumeId).Order().ToArray());
                    Assert.All(harness.Backend.Mounts, m => Assert.Equal(MountAccessMode.ReadWrite, m.AccessMode));

                    // Click Copy GitHub Report on Device node and verify actual container topology is populated.
                    SelectDeviceNode(form);
                    Click(Button(form, "Copy GitHub Report"));
                    Assert.NotNull(reportText);
                    Assert.Contains(ContainerHex, reportText);
                    Assert.Contains("Alpha", reportText);
                    Assert.Contains("Beta", reportText);
                });
            }
            catch (Exception ex)
            {
                error = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(25)));
        if (error is not null) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(error).Throw();
    }

    [Fact]
    public async Task UserClicksFixOnDegradedMultiVolumeReadOnlyFallbackAndRecoversToReadWrite()
    {
        using var harness = new E2EHarness(startMounted: true, startDegradedReadOnly: true);
        await harness.Worker.RefreshAsync(false, CancellationToken.None);

        Exception? error = null;
        var thread = new Thread(() =>
        {
            try
            {
                RunSync(async () =>
                {
                    using var form = harness.CreateBoundDashboard();
                    harness.ApplyLatestToForm(form);

                    Assert.All(harness.Backend.Mounts, m => Assert.Equal(MountAccessMode.ReadOnly, m.AccessMode));
                    SelectVolumeNode(form, "Beta");

                    var fixBtn = Controls(form).OfType<Button>().Single(b => b.Text == "Fix" && IsLocallyVisible(b));
                    Assert.True(fixBtn.Enabled);
                    Click(fixBtn);
                    await WaitUntilAsync(
                        () => harness.Backend.Mounts.Any(m => m.VolumeId == Beta.VolumeId && m.AccessMode == MountAccessMode.ReadWrite),
                        TimeSpan.FromSeconds(5),
                        harness);
                    harness.ApplyLatestToForm(form);

                    var updatedBeta = harness.Backend.Mounts.Single(m => m.VolumeId == Beta.VolumeId);
                    Assert.Equal(MountAccessMode.ReadWrite, updatedBeta.AccessMode);
                    Assert.Equal("S:\\", updatedBeta.MountPoint);
                    Assert.Contains(harness.Backend.Mounts, m => m.VolumeId == Alpha.VolumeId);
                });
            }
            catch (Exception ex)
            {
                error = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(25)));
        if (error is not null) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(error).Throw();
    }

    [Fact]
    public async Task UserClicksFixOnUnrecognizedOrFailedStartupProblemCardAndRecoversDrive()
    {
        using var harness = new E2EHarness(startMounted: false, startUnrecognizedUntilRescan: true);
        await harness.Worker.RefreshAsync(false, CancellationToken.None);

        Exception? error = null;
        var thread = new Thread(() =>
        {
            try
            {
                RunSync(async () =>
                {
                    using var form = harness.CreateBoundDashboard();
                    // Initially zero drives were recognized and service reports error -> Problem idle card MUST appear with "Fix".
                    var initialProblem = harness.Publisher.Latest with
                    {
                        State = RuntimeState.Error,
                        LastError = "Drive failed initial recognition.",
                        Warnings = ["Drive failed initial recognition."],
                        ConnectedInventory = [],
                    };
                    form.ApplyStatus(initialProblem);

                    var fixBtn = Controls(form).OfType<Button>().Single(b => b.Text == "Fix" && IsLocallyVisible(b));
                    Assert.True(fixBtn.Enabled);
                    Assert.DoesNotContain(Controls(form).OfType<Button>(), b => b.Text == "Mount" && IsLocallyVisible(b));

                    Click(fixBtn);
                    await WaitUntilAsync(() => harness.Backend.Mounts.Count == 2, TimeSpan.FromSeconds(5));
                    harness.ApplyLatestToForm(form);

                    Assert.Equal(2, harness.Backend.Mounts.Count);
                    Assert.All(harness.Backend.Mounts, m => Assert.Equal(MountAccessMode.ReadWrite, m.AccessMode));
                });
            }
            catch (Exception ex)
            {
                error = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(25)));
        if (error is not null) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(error).Throw();
    }

    [Fact]
    public async Task UserClicksContainerUnmountMountAndDeviceContextMenuEject()
    {
        using var harness = new E2EHarness(startMounted: true);
        await harness.Worker.RefreshAsync(false, CancellationToken.None);

        Exception? error = null;
        var thread = new Thread(() =>
        {
            try
            {
                RunSync(async () =>
                {
                    using var form = harness.CreateBoundDashboard();
                    harness.ApplyLatestToForm(form);

                    // Select Container node -> Mount/Unmount container work as container-wide actions.
                    SelectContainerNode(form);
                    var unmountContainer = Button(form, "Unmount container");
                    Assert.True(IsLocallyVisible(unmountContainer) && unmountContainer.Enabled);
                    Click(unmountContainer);
                    await WaitUntilAsync(() => harness.Backend.Mounts.Count == 0 && harness.ActiveCalls == 0, TimeSpan.FromSeconds(20), harness);
                    harness.ApplyLatestToForm(form);

                    SelectContainerNode(form);
                    var mountContainer = Button(form, "Mount container");
                    Assert.True(IsLocallyVisible(mountContainer) && mountContainer.Enabled);
                    Click(mountContainer);
                    await WaitUntilAsync(() => harness.Backend.Mounts.Count == 2 && harness.ActiveCalls == 0, TimeSpan.FromSeconds(10), harness);
                    harness.ApplyLatestToForm(form);

                    // Right-click Device node -> context menu must expose Eject Physical Device, Rescan device, Copy Device ID.
                    SelectDeviceNode(form);
                    var menu = (ContextMenuStrip)typeof(DashboardForm).GetField("_treeContextMenu", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(form)!;
                    typeof(DashboardForm).GetMethod("PopulateContextMenu", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(form, null);
                    var labels = menu.Items.OfType<ToolStripMenuItem>().Select(i => i.Text).ToArray();
                    Assert.Contains("Eject Physical Device", labels);
                    Assert.Contains("Rescan device", labels);
                    Assert.Contains("Copy Device ID", labels);

                    var ejectDeviceItem = menu.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "Eject Physical Device");
                    ejectDeviceItem.PerformClick();
                    await WaitUntilAsync(() => harness.Backend.Mounts.Count == 0, TimeSpan.FromSeconds(20), harness);
                });
            }
            catch (Exception ex)
            {
                error = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(25)));
        if (error is not null) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(error).Throw();
    }

    private sealed class E2EHarness : IDisposable
    {
        private static readonly AsyncLocal<E2EHarness?> s_current = new();
        public static E2EHarness? Current => s_current.Value;
        public E2EBackend Backend { get; }
        public RuntimeStatusPublisher Publisher { get; } = new();
        public ApfsMountWorker Worker { get; }
        public AgentControlCommandExecutor Executor { get; }
        public int ActiveCalls { get; private set; }
        public Exception? LastError { get; private set; }
        public List<string> Trace { get; } = [];

        public E2EHarness(bool startMounted, bool startDegradedReadOnly = false, bool startUnrecognizedUntilRescan = false)
        {
            s_current.Value = this;
            Backend = new(startMounted, startDegradedReadOnly, startUnrecognizedUntilRescan);
            var options = new FixedOptionsMonitor(new ServiceHostOptions
            {
                AutoMountEnabled = true,
                EnableNativeWrite = true,
                WriteRolloutChannel = "Enabled",
                WriteBackendMode = "Native",
                NativeWriteAllowRawPhysicalDevices = true,
                NativeWritePromotionPolicy = "Pilot",
                NativeAutoRemountOnReconnect = true,
                ReadWriteMode = "RwWithRoFallback",
            });
            Worker = new ApfsMountWorker(NullLogger<ApfsMountWorker>.Instance, Backend, new FixedLetters(), Publisher, options);
            Executor = new AgentControlCommandExecutor(Worker, quitMarkerWriter: _ => true);
        }

        public DashboardForm CreateBoundDashboard(Action<string>? copyText = null) => new(
            _ => Task.CompletedTask,
            ejectAsync: _ => Task.CompletedTask,
            fixAsync: _ => TrackAsync("global-fix", GlobalFixAsync),
            ejectVolumeAsync: row => TrackAsync($"eject:{row.VolumeName}", () => ExecuteVolumeAsync(row, ApfsControlCommands.Eject)),
            fixVolumeAsync: row => TrackAsync($"fix:{row.VolumeName}", () => ExecuteVolumeAsync(row, ApfsControlCommands.Fix)),
            mountVolumeAsync: row => TrackAsync($"mount:{row.VolumeName}", () => ExecuteVolumeAsync(row, ApfsControlCommands.Mount)),
            rescanAsync: () => TrackAsync("rescan", () => { Backend.Recognized = true; return Worker.RefreshAsync(false, CancellationToken.None); }),
            mountContainerAsync: (dev, ctr) => TrackAsync("ctr-mount", () => ExecuteContainerAsync(dev, ctr, ApfsControlCommands.ContainerMount)),
            unmountContainerAsync: (dev, ctr) => TrackAsync("ctr-unmount", () => ExecuteContainerAsync(dev, ctr, ApfsControlCommands.ContainerUnmount)),
            ejectDeviceAsync: dev => TrackAsync("dev-eject", () => ExecuteDeviceAsync(dev)),
            fixContainerAsync: rows => TrackAsync("ctr-fix", () => ExecuteContainerFixAsync(rows)),
            copyText: copyText);

        private async Task TrackAsync(string label, Func<Task> action)
        {
            ActiveCalls++;
            Trace.Add($"+{label}");
            try
            {
                await action().ConfigureAwait(true);
                Trace.Add($"-{label}:ok");
            }
            catch (Exception ex)
            {
                LastError = ex;
                Trace.Add($"-{label}:ERR:{ex.GetType().Name}:{ex.Message}");
            }
            finally
            {
                ActiveCalls--;
            }
        }

        public void ApplyLatestToForm(DashboardForm form) => form.ApplyStatus(Publisher.Latest);

        private async Task ExecuteVolumeAsync(DriveDashboardRow row, string command)
        {
            var req = DriveDashboardPresenter.CreateSelectedRequest(Publisher.Latest, row, command);
            var res = await Executor.ExecuteAsync(req, CancellationToken.None);
            if (!res.Success) throw new InvalidOperationException(res.Diagnostic ?? "Operation failed.");
        }

        private async Task ExecuteContainerAsync(string deviceId, string containerUuid, string command)
        {
            var rows = DriveDashboardPresenter.BuildRows(Publisher.Latest)
                .Where(r => string.Equals(r.DeviceId, deviceId, StringComparison.OrdinalIgnoreCase) &&
                    ApfsTopology.MatchesContainerUuid(containerUuid, r.CatalogContainerUuid))
                .ToArray();
            var req = DriveDashboardPresenter.CreateContainerRequest(Publisher.Latest, rows, command);
            var res = await Executor.ExecuteAsync(req, CancellationToken.None);
            if (!res.Success) throw new InvalidOperationException(res.Diagnostic ?? "Container operation failed.");
        }

        private async Task ExecuteDeviceAsync(string deviceId)
        {
            var rows = DriveDashboardPresenter.BuildRows(Publisher.Latest)
                .Where(r => string.Equals(r.DeviceId, deviceId, StringComparison.OrdinalIgnoreCase) &&
                    !string.IsNullOrWhiteSpace(r.VolumeId))
                .ToArray();
            var req = DriveDashboardPresenter.CreateDeviceRequest(Publisher.Latest, rows);
            var res = await Executor.ExecuteAsync(req, CancellationToken.None);
            if (!res.Success) throw new InvalidOperationException(res.Diagnostic ?? "Device eject failed.");
        }

        private async Task ExecuteContainerFixAsync(IReadOnlyList<DriveDashboardRow> rows)
        {
            var flow = ContainerFixFlow.Capture(Publisher.Latest, rows);
            var report = await flow.RunAsync(() => Publisher.Latest,
                req => Executor.ExecuteAsync(req, CancellationToken.None), _ => Task.FromResult(false));
            if (!report.Success) throw new InvalidOperationException(report.Summary);
        }

        private async Task GlobalFixAsync()
        {
            Backend.Recognized = true;
            var res = await Worker.RefreshAsync(true, CancellationToken.None);
            if (!res.Success) throw new InvalidOperationException(res.Message);
        }

        public void Dispose() => Worker.Dispose();
    }

    private sealed class E2EBackend : IApfsBackend, IContainerMountBackend, ILiveVolumeVerificationBackend
    {
        private int _nextPid = 500;
        private readonly Dictionary<int, HashSet<string>> _hostMountPoints = [];
        private readonly Dictionary<string, UnmountResult> _completedHostStops = new(StringComparer.OrdinalIgnoreCase);
        public bool Recognized { get; set; }
        public List<MountedVolumeState> Mounts { get; } = [];
        public ApfsDiscoveryTopology TopologySnapshot { get; }

        public E2EBackend(bool startMounted, bool startDegradedReadOnly, bool startUnrecognizedUntilRescan)
        {
            Recognized = !startUnrecognizedUntilRescan;
            TopologySnapshot = BuildTopology();
            if (startMounted)
            {
                var pid = _nextPid++;
                var mode = startDegradedReadOnly ? MountAccessMode.ReadOnly : MountAccessMode.ReadWrite;
                Mounts.Add(CreateMount(Alpha, 'R', mode, pid, InitialBirthUtc, startDegradedReadOnly));
                Mounts.Add(CreateMount(Beta, 'S', mode, pid, InitialBirthUtc, startDegradedReadOnly));
                _hostMountPoints[pid] = new HashSet<string>(["R:\\", "S:\\"], StringComparer.OrdinalIgnoreCase);
            }
        }

        public Task<IReadOnlyList<DeviceInfo>> ProbeDevicesAsync(CancellationToken token)
            => Task.FromResult<IReadOnlyList<DeviceInfo>>(Recognized ? [new(DeviceId, "SanDisk APFS USB", true)] : []);

        public Task<IReadOnlyList<VolumeInfo>> ProbeVolumesAsync(string deviceId, CancellationToken token)
            => Task.FromResult<IReadOnlyList<VolumeInfo>>(Recognized ? [Alpha, Beta] : []);

        public Task<IReadOnlyList<DeviceInventory>> ProbeInventoryAsync(bool authoritative, CancellationToken token)
            => Task.FromResult<IReadOnlyList<DeviceInventory>>(Recognized
                ? [new(new(DeviceId, "SanDisk APFS USB", true), [Alpha, Beta], TopologySnapshot)]
                : []);

        public Task<IReadOnlyList<MountedVolumeState>> GetMountStateAsync(CancellationToken token)
            => Task.FromResult<IReadOnlyList<MountedVolumeState>>(Mounts.ToArray());

        public Task<MountResult> MountAsync(MountRequest request, CancellationToken token)
        {
            var volume = request.VolumeId.EndsWith("Alpha", StringComparison.OrdinalIgnoreCase) ? Alpha : Beta;
            Mounts.RemoveAll(m => m.VolumeId == volume.VolumeId);
            var sharedPid = Mounts.FirstOrDefault()?.HostProcessId ?? _nextPid++;
            var sharedBirth = Mounts.FirstOrDefault()?.HostProcessCreationTimeFileTimeUtc ?? (InitialBirthUtc + TimeSpan.FromMinutes(_nextPid).Ticks);
            var point = $"{request.DriveLetter}:\\";
            _completedHostStops.Remove(point);
            if (!_hostMountPoints.TryGetValue(sharedPid, out var hostPoints))
            {
                hostPoints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                _hostMountPoints[sharedPid] = hostPoints;
            }
            hostPoints.Add(point);
            Mounts.Add(CreateMount(volume, request.DriveLetter, request.AccessMode, sharedPid, sharedBirth, degraded: false));
            return Task.FromResult(new MountResult(true, point, null, request.AccessMode,
                IsReadOnly: request.AccessMode == MountAccessMode.ReadOnly,
                WriteEnabled: request.AccessMode == MountAccessMode.ReadWrite,
                WriteBackend: "Native", CommitModel: NativeWriteCommitModel.CanonicalApfsCheckpoint,
                NativeWriteReadiness: NativeWriteReadiness.CommitReady,
                NativeWriteSafetyState: request.AccessMode == MountAccessMode.ReadWrite ? NativeWriteSafetyState.PilotReadWrite : NativeWriteSafetyState.ReadOnlyFallback,
                MountReady: true, HostProcessId: sharedPid));
        }

        public Task<IReadOnlyList<MountResult>> MountContainerAsync(IReadOnlyList<MountRequest> requests, CancellationToken token)
        {
            var pid = _nextPid++;
            var birth = InitialBirthUtc + TimeSpan.FromMinutes(pid).Ticks;
            var hostPoints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            _hostMountPoints[pid] = hostPoints;
            var results = new List<MountResult>(requests.Count);
            foreach (var request in requests)
            {
                var volume = request.VolumeId.EndsWith("Alpha", StringComparison.OrdinalIgnoreCase) ? Alpha : Beta;
                Mounts.RemoveAll(m => m.VolumeId == volume.VolumeId);
                var point = $"{request.DriveLetter}:\\";
                _completedHostStops.Remove(point);
                hostPoints.Add(point);
                Mounts.Add(CreateMount(volume, request.DriveLetter, request.AccessMode, pid, birth, degraded: false));
                results.Add(new MountResult(true, point, null, request.AccessMode,
                    IsReadOnly: request.AccessMode == MountAccessMode.ReadOnly,
                    WriteEnabled: request.AccessMode == MountAccessMode.ReadWrite,
                    WriteBackend: "Native", CommitModel: NativeWriteCommitModel.CanonicalApfsCheckpoint,
                    NativeWriteReadiness: NativeWriteReadiness.CommitReady,
                    NativeWriteSafetyState: request.AccessMode == MountAccessMode.ReadWrite ? NativeWriteSafetyState.PilotReadWrite : NativeWriteSafetyState.ReadOnlyFallback,
                    MountReady: true, HostProcessId: pid));
            }
            return Task.FromResult<IReadOnlyList<MountResult>>(results);
        }

        public Task<UnmountResult> UnmountAsync(string mountPoint, CancellationToken token)
        {
            if (_completedHostStops.Remove(mountPoint, out var completed))
            {
                return Task.FromResult(completed);
            }

            var match = Mounts.SingleOrDefault(m => string.Equals(m.MountPoint, mountPoint, StringComparison.OrdinalIgnoreCase));
            if (match is null) return Task.FromResult(new UnmountResult(false, mountPoint, "Not mounted."));
            Mounts.Remove(match);
            var hostReleased = Mounts.All(m => m.HostProcessId != match.HostProcessId);
            if (hostReleased && _hostMountPoints.Remove(match.HostProcessId, out var members))
            {
                foreach (var memberPoint in members)
                {
                    if (!string.Equals(memberPoint, mountPoint, StringComparison.OrdinalIgnoreCase))
                    {
                        _completedHostStops[memberPoint] = new UnmountResult(true, memberPoint, null,
                            MountRemoved: true, HostOwnershipReleased: true, PendingDurabilityCleared: true);
                    }
                }
            }
            return Task.FromResult(new UnmountResult(true, mountPoint, null, MountRemoved: true,
                HostOwnershipReleased: hostReleased, PendingDurabilityCleared: true)
            {
                ContainerMemberDetached = !hostReleased,
            });
        }

        public Task<LiveVolumeVerificationResult> VerifyLiveVolumeAsync(LiveVolumeVerificationScope scope, CancellationToken token)
            => Task.FromResult(new LiveVolumeVerificationResult(true, "VolumeVerificationReport", BuildReport(scope)));

        public Task<LiveVolumeVerificationResult> VerifyLiveVolumeMetadataAsync(LiveVolumeVerificationScope scope, CancellationToken token)
            => Task.FromResult(new LiveVolumeVerificationResult(true, "VolumeVerificationReport", BuildReport(scope)));

        private static MountedVolumeState CreateMount(VolumeInfo v, char letter, MountAccessMode mode, int pid, long birth, bool degraded)
        {
            var scope = new LiveVolumeVerificationScope($"held:{v.DeviceId}", "retained-admitted-raw",
                v.CatalogContainerUuid!, v.CatalogVolumeUuid!, v.CatalogVolumeObjectId!.Value.ToString(CultureInfo.InvariantCulture),
                "90", "0", "2097152");
            return new MountedVolumeState(
                v.VolumeId, $"{letter}:\\", mode, v.VolumeName, v.DeviceId, "SanDisk APFS USB",
                WriteBackend: "Native", CommitModel: NativeWriteCommitModel.CanonicalApfsCheckpoint,
                NativeWriteReadiness: degraded ? NativeWriteReadiness.RecoveryMode : NativeWriteReadiness.CommitReady,
                NativeWriteEngineState: NativeWriteEngineState.HardwareValidated,
                NativeWriteValidationState: NativeWriteValidationState.HardwarePilotValidated,
                RecoveryActive: degraded,
                RecoveryReason: degraded ? "previous-ro-fallback" : null,
                NativeWriteSafetyState: mode == MountAccessMode.ReadWrite && !degraded ? NativeWriteSafetyState.PilotReadWrite : NativeWriteSafetyState.ReadOnlyFallback,
                RecoveryIdentity: v.RecoveryIdentity,
                MountReady: !degraded,
                HostProcessId: pid,
                WalAcceptedSequence: 2, WalApfsDurableSequence: 2, WalCleanupSequence: 2,
                CatalogVolumeId: v.CatalogVolumeId, CatalogContainerUuid: v.CatalogContainerUuid,
                CatalogVolumeObjectId: v.CatalogVolumeObjectId, CatalogDecision: v.CatalogDecision,
                CatalogReasons: v.CatalogReasons, CatalogAutoMountAllowed: v.CatalogAutoMountAllowed,
                CatalogVolumeUuid: v.CatalogVolumeUuid,
                VolumeVerificationSupported: true,
                VolumeVerificationScope: scope,
                RuntimeWatermarksKnown: !degraded,
                HostProcessCreationTimeFileTimeUtc: birth);
        }

        private static LiveVolumeVerificationReport BuildReport(LiveVolumeVerificationScope scope)
        {
            var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
            var json = JsonSerializer.SerializeToNode(new
            {
                format = "apfs-access-live-volume-verification", version = 1, readOnly = true, requestedScope = scope,
                limits = new { maxReads = "65536", maxReadBytes = "268435456", maxRecords = "1000000", maxRecordBytes = "268435456",
                    maxSessions = 100, maxElapsedMs = "5000", timeLimitKind = "cooperative-read-boundaries" },
                requireWholeVolume = false, requirePayloadContentHashes = false, elapsedMs = "2",
                selected = new { scope, checkpointPhysicalBlock = "19", volumeSuperblockPhysicalBlock = "4",
                    volumeSuperblockXid = "90", rootOid = "8293", rootPhysicalBlock = "8" },
                outcome = 1, outcomeName = "Complete",
                wholeVolumeVerified = false, payloadContentHashesVerified = false, sourceReads = "10", sourceReadBytes = "40960",
                coveredFilesystemRecords = "2", coveredPhysicalExtents = "1",
                allocationCensus = new { blockSizeBytes = "4096", containerBlockCount = "512", currentMetadataBlocks = "10",
                    currentPayloadBlocks = "1", unattributedMainBlocks = "0", unattributedInternalBlocks = "0",
                    unattributedMainRanges = Array.Empty<object>(), unattributedInternalRanges = Array.Empty<object>() },
                findings = Array.Empty<object>(),
                coverage = Enumerable.Range(1, 20).Select(check => new { check, implemented = check <= 11 || check >= 17,
                    required = check <= 11 || check >= 17, state = check is 15 or 16 ? 4 : check is >= 12 and <= 14 ? 1 : 2,
                    scopeDetail = "covered metadata" }).ToArray(),
                repair = new { planId = "", refusal = 1, nextActionableCandidate = (string?)null }
            }, options)!.AsObject();
            json["repair"]!["planId"] = ComputePlanId(json);
            return LiveVolumeVerificationReport.Parse(JsonSerializer.SerializeToElement(json));
        }

        private static string ComputePlanId(JsonObject node)
        {
            using var document = JsonDocument.Parse(node.ToJsonString());
            var root = document.RootElement;
            var builder = new StringBuilder("apfs-verifier-refusal-v1|");
            void Add(string value) => builder.Append(Encoding.UTF8.GetByteCount(value).ToString(CultureInfo.InvariantCulture)).Append(':').Append(value);
            void Fields(JsonElement obj, string names)
            {
                foreach (var name in names.Split(' '))
                {
                    var value = obj.GetProperty(name);
                    Add(value.ValueKind switch
                    {
                        JsonValueKind.String => value.GetString()!,
                        JsonValueKind.Null => "unknown",
                        JsonValueKind.True => "1",
                        JsonValueKind.False => "0",
                        _ => value.GetRawText(),
                    });
                }
            }
            const string keys = "storeOffsetBytes storeSizeBytes containerUuid volumeUuid volumeOid checkpointXid";
            Fields(root.GetProperty("requestedScope"), "sourceIdentity " + keys);
            Add("1");
            Fields(root.GetProperty("selected").GetProperty("scope"), keys);
            Fields(root.GetProperty("selected"), "checkpointPhysicalBlock volumeSuperblockPhysicalBlock volumeSuperblockXid rootOid rootPhysicalBlock");
            Fields(root.GetProperty("limits"), "maxReads maxReadBytes maxRecords maxRecordBytes");
            Fields(root, "requireWholeVolume requirePayloadContentHashes outcome");
            Fields(root.GetProperty("repair"), "refusal");
            var findings = root.GetProperty("findings");
            Add(findings.GetArrayLength().ToString(CultureInfo.InvariantCulture));
            foreach (var value in findings.EnumerateArray()) Fields(value, "check code severity volumeOid objectId physicalBlock checkpointXid failedSourceOffsetBytes detail");
            var coverage = root.GetProperty("coverage");
            Add(coverage.GetArrayLength().ToString(CultureInfo.InvariantCulture));
            foreach (var value in coverage.EnumerateArray()) Fields(value, "check implemented required state");
            return builder.ToString();
        }

        private static ApfsDiscoveryTopology BuildTopology()
        {
            var disk = ApfsTopology.BuildDiskId("physical92");
            var partUuid = Guid.Parse("dddddddd-2222-3333-4444-555555555555");
            var partition = ApfsTopology.BuildPartitionId(partUuid);
            var store = ApfsTopology.BuildStoreId(partUuid);
            var container = ApfsTopology.BuildContainerId(ContainerHex);
            var vols = new[] { Alpha, Beta }.Select(v => new ApfsVolumeRecord(v.CatalogVolumeId!, v.CatalogVolumeUuid!,
                v.CatalogVolumeObjectId!.Value.ToString(CultureInfo.InvariantCulture), container, v.VolumeName,
                true, ["data"], 0, null, "sensitive", "none", false, [], [], [], "4", "90", [])).ToArray();
            return new(1, DeviceId, [disk], new(
                [new(disk, DeviceId, null, 4 * 1024 * 1024)],
                [new(partition, partUuid.ToString("D"), disk, 1, 1024 * 1024, 2 * 1024 * 1024, "7c3457ef-0000-11aa-aa11-00306543ecac", "apfs")],
                [new(store, partUuid.ToString("D"), partition, container, 1024 * 1024, 2 * 1024 * 1024)],
                [new(container, ContainerHex, 4096, [store], vols.Select(v => v.Id).ToArray(), false, "90", [], [], [], [])],
                vols, []));
        }
    }

    private sealed class FixedOptionsMonitor(ServiceHostOptions value) : IOptionsMonitor<ServiceHostOptions>
    {
        public ServiceHostOptions CurrentValue => value;
        public ServiceHostOptions Get(string? name) => value;
        public IDisposable? OnChange(Action<ServiceHostOptions, string?> listener) => null;
    }

    private sealed class FixedLetters : IMountPolicy
    {
        public bool ShouldAutoMount(VolumeInfo volume) => true;
        public char SelectDriveLetter(VolumeInfo volume, IReadOnlySet<char> usedLetters)
        {
            var preferred = volume.VolumeId.EndsWith("Alpha", StringComparison.OrdinalIgnoreCase) ? 'R' : 'S';
            if (!usedLetters.Contains(preferred)) return preferred;
            return Enumerable.Range('M', 14).Select(i => (char)i).First(c => !usedLetters.Contains(c));
        }
    }

    private static void RunSync(Func<Task> action)
    {
        using var frame = new WindowsFormsSynchronizationContext();
        SynchronizationContext.SetSynchronizationContext(frame);
        var task = action();
        while (!task.IsCompleted)
        {
            Application.DoEvents();
            Thread.Sleep(10);
        }
        task.GetAwaiter().GetResult();
    }

    private static async Task WaitUntilAsync(Func<bool> predicate, TimeSpan timeout, E2EHarness? harness = null)
    {
        harness ??= E2EHarness.Current;
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            if (harness?.LastError is { } err)
            {
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(err).Throw();
            }

            if (predicate() && (harness is null || harness.ActiveCalls == 0))
            {
                Application.DoEvents();
                await Task.Delay(25);
                if (harness?.LastError is { } errAfter)
                {
                    System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(errAfter).Throw();
                }

                return;
            }

            Application.DoEvents();
            await Task.Delay(25);
        }
        if (harness?.LastError is { } finalErr)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(finalErr).Throw();
        }
        var diag = harness is null ? "no-harness" : $"ActiveCalls={harness.ActiveCalls}, Mounts={harness.Backend.Mounts.Count}, Trace=[{string.Join(", ", harness.Trace)}]";
        Assert.True(predicate() && (harness is null || harness.ActiveCalls == 0), $"Timed out waiting for async UI action completion ({diag}).");
    }

    private static void SelectVolumeNode(DashboardForm form, string volumeName)
    {
        var tree = Controls(form).OfType<TreeView>().Single();
        _ = tree.Handle;
        tree.SelectedNode = Enumerate(tree.Nodes).Single(n => n.Tag is TopologyDashboardNode { Row: { } row } && row.VolumeName == volumeName);
    }

    private static void SelectContainerNode(DashboardForm form)
    {
        var tree = Controls(form).OfType<TreeView>().Single();
        _ = tree.Handle;
        tree.SelectedNode = Enumerate(tree.Nodes).Single(n => n.Tag is TopologyDashboardNode { Row: null } node &&
            node.Text.StartsWith("APFS container", StringComparison.Ordinal));
    }

    private static void SelectDeviceNode(DashboardForm form)
    {
        var tree = Controls(form).OfType<TreeView>().Single();
        _ = tree.Handle;
        tree.SelectedNode = Enumerate(tree.Nodes).First(n => n.Tag is TopologyDashboardNode { Row: null } node &&
            node.Id.Contains("apfs-disk:", StringComparison.Ordinal));
    }

    private static Button Button(DashboardForm form, string text) => Controls(form).OfType<Button>().Single(b => b.Text == text);
    private static bool IsLocallyVisible(Control control)
        => (bool)typeof(Control).GetMethod("GetState", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(control, [2])!;
    private static void Click(Button button) => typeof(Button).GetMethod("OnClick", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(button, [EventArgs.Empty]);
    private static IEnumerable<TreeNode> Enumerate(TreeNodeCollection nodes)
    {
        foreach (TreeNode node in nodes)
        {
            yield return node;
            foreach (var child in Enumerate(node.Nodes)) yield return child;
        }
    }
    private static IEnumerable<Control> Controls(Control root)
    {
        foreach (Control c in root.Controls)
        {
            yield return c;
            foreach (var child in Controls(c)) yield return child;
        }
    }
}
