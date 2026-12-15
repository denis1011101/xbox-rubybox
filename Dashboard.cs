using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using Windows.ApplicationModel;
using Windows.Networking;
using Windows.Networking.Connectivity;
using Windows.System;
using Windows.UI;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Media;

namespace RubyBox {
    sealed class Dashboard : Grid {
        [DllImport("rubybox.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern void StartRubyBox(byte[] ip, byte[] path);
        [DllImport("rubybox.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern IntPtr RubyBoxStatus();
        [DllImport("rubybox.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern void ReleaseStatus(IntPtr ptr);

        readonly DispatcherTimer timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        readonly TextBlock address, key, status, memory;
        readonly StackPanel panel = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Spacing = 12 };

        public Dashboard() {
            Background = new SolidColorBrush(Color.FromArgb(255, 19, 20, 32));
            Padding = new Thickness(60, 32, 60, 32);
            Children.Add(panel);
            Line("RubyBox   /   Qwen2.5-Coder 0.5B", 25, Colors.LightCoral);
            address = Line("", 34, Colors.White);
            key = Line("", 29, Colors.White);
            key.FontFamily = new FontFamily("Consolas");
            status = Line("Запуск…", 24, Colors.Aquamarine);
            memory = Line("", 18, Colors.LightGray);
            Line("Оставь приложение открытым. Ключ действует до перезапуска.\nНе показывай ключ на фото экрана.", 17, Colors.LightGray);
            timer.Tick += (s,e) => Refresh();
            Loaded += (s,e) => Start();
            Unloaded += (s,e) => timer.Stop();
        }

        TextBlock Line(string text, int size, Color color) {
            var label = new TextBlock { Text = text, FontSize = size, Foreground = new SolidColorBrush(color), TextWrapping = TextWrapping.Wrap };
            panel.Children.Add(label);
            return label;
        }

        static bool PrivateIPv4(string host) {
            if (!IPAddress.TryParse(host, out var ip)) return false;
            var b = ip.GetAddressBytes();
            return b.Length == 4 && (b[0] == 10 || (b[0] == 192 && b[1] == 168) ||
                (b[0] == 172 && b[1] >= 16 && b[1] <= 31));
        }

        void Start() {
            try {
                var ip = NetworkInformation.GetHostNames().Where(h => h.Type == HostNameType.Ipv4 && h.IPInformation != null)
                    .Select(h => h.CanonicalName).FirstOrDefault(PrivateIPv4);
                if (ip == null) {
                    status.Text = "Подключи Xbox к домашней сети и перезапусти RubyBox.";
                    return;
                }
                var path = Path.Combine(Package.Current.InstalledLocation.Path, "model.gguf");
                StartRubyBox(Encoding.UTF8.GetBytes(ip + "\0"), Encoding.UTF8.GetBytes(path + "\0"));
                timer.Start();
            } catch (Exception ex) { status.Text = ex.Message; }
        }

        void Refresh() {
            try {
                var ptr = RubyBoxStatus();
                if (ptr == IntPtr.Zero) return;
                string[] lines;
                try {
                    int n = 0;
                    while (n < 2048 && Marshal.ReadByte(ptr, n) != 0) n++;
                    var bytes = new byte[n];
                    Marshal.Copy(ptr, bytes, 0, n);
                    lines = Encoding.UTF8.GetString(bytes).Split('\n');
                } finally { ReleaseStatus(ptr); }
                if (lines.Length == 3) {
                    address.Text = lines[0];
                    key.Text = lines[1];
                }
                status.Text = lines.Last();
                memory.Text = $"Память приложения   {MemoryManager.AppMemoryUsage >> 20} / {MemoryManager.AppMemoryUsageLimit >> 20} МиБ";
            } catch (Exception ex) {
                timer.Stop();
                status.Text = ex.Message;
            }
        }
    }
}
