using NetConnect.Shadowsocks;

namespace NetConnect;

public sealed class MainForm : Form
{
    private readonly ProxyConfig _config;
    private readonly TextBox _txtUri = new() { PlaceholderText = "ss://..." };
    private readonly TextBox _txtHost = new() { PlaceholderText = "Сервер" };
    private readonly TextBox _txtPort = new() { PlaceholderText = "Порт" };
    private readonly TextBox _txtPassword = new() { PlaceholderText = "Пароль" };
    private readonly TextBox _txtLocalPort = new() { PlaceholderText = "Локальный порт" };
    private readonly ComboBox _cmbMethod = new() { DropDownStyle = ComboBoxStyle.DropDownList };
    private readonly CheckBox _chkSystemProxy = new() { Text = "Включать системный прокси Windows" };
    private readonly Button _btnImport = new() { Text = "Импорт" };
    private readonly Button _btnConnect = new() { Text = "Подключить" };
    private readonly Label _lblStatus = new() { Text = "Отключено", AutoSize = true };
    private readonly NotifyIcon _tray;
    private Socks5Server? _server;
    private bool _connected;

    public MainForm()
    {
        _config = ProxyConfig.Load();

        Text = "NetConnect — SS-клиент";
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(460, 330);

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(12),
            ColumnCount = 3,
            RowCount = 8,
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 110));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 90));

        void Add(Control control, int row, int column, int rowSpan = 1, int columnSpan = 1)
        {
            layout.Controls.Add(control, column, row);
            layout.SetRowSpan(control, rowSpan);
            layout.SetColumnSpan(control, columnSpan);
        }

        Add(new Label { Text = "Ссылка ss://", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 0);
        Add(_txtUri, 0, 1, 1, 2);
        Add(_btnImport, 1, 2);

        Add(new Label { Text = "Сервер", AutoSize = true, Anchor = AnchorStyles.Left }, 1, 0);
        Add(_txtHost, 1, 1);
        Add(new Label { Text = "Порт", AutoSize = true, Anchor = AnchorStyles.Left }, 2, 0);
        Add(_txtPort, 2, 1);

        Add(new Label { Text = "Пароль", AutoSize = true, Anchor = AnchorStyles.Left }, 3, 0);
        Add(_txtPassword, 3, 1);
        Add(new Label { Text = "Метод", AutoSize = true, Anchor = AnchorStyles.Left }, 4, 0);
        Add(_cmbMethod, 4, 1);

        Add(new Label { Text = "Локальный порт", AutoSize = true, Anchor = AnchorStyles.Left }, 5, 0);
        Add(_txtLocalPort, 5, 1);

        Add(_chkSystemProxy, 6, 0, 1, 2);
        Add(_btnConnect, 6, 2);
        Add(_lblStatus, 7, 0, 1, 3);

        Controls.Add(layout);

        _cmbMethod.Items.AddRange(CipherFactory.SupportedMethods);

        _btnImport.Click += BtnImport_Click;
        _btnConnect.Click += BtnConnect_Click;

        _tray = new NotifyIcon
        {
            Icon = System.Drawing.SystemIcons.Shield,
            Text = "NetConnect",
            Visible = true,
        };
        _tray.DoubleClick += (_, _) =>
        {
            Show();
            WindowState = FormWindowState.Normal;
        };

        LoadConfigToForm();
        FormClosing += MainForm_FormClosing;
    }

    private void LoadConfigToForm()
    {
        _txtHost.Text = _config.Server;
        _txtPort.Text = _config.ServerPort.ToString();
        _txtPassword.Text = _config.Password;
        _txtLocalPort.Text = _config.LocalPort.ToString();
        _chkSystemProxy.Checked = _config.SetSystemProxy;
        var index = _cmbMethod.Items.IndexOf(_config.Method);
        _cmbMethod.SelectedIndex = index >= 0 ? index : 0;
    }

    private bool SaveFormToConfig()
    {
        if (string.IsNullOrWhiteSpace(_txtHost.Text))
            return Fail("Укажите адрес сервера");
        if (!int.TryParse(_txtPort.Text, out var serverPort) || serverPort is < 1 or > 65535)
            return Fail("Неверный порт сервера");
        if (string.IsNullOrWhiteSpace(_txtPassword.Text))
            return Fail("Укажите пароль");
        if (!int.TryParse(_txtLocalPort.Text, out var localPort) || localPort is < 1 or > 65535)
            return Fail("Неверный локальный порт");

        _config.Server = _txtHost.Text.Trim();
        _config.ServerPort = serverPort;
        _config.Password = _txtPassword.Text;
        _config.Method = _cmbMethod.SelectedItem?.ToString() ?? CipherFactory.SupportedMethods[0];
        _config.LocalPort = localPort;
        _config.SetSystemProxy = _chkSystemProxy.Checked;
        _config.Save();
        return true;
    }

    private static bool Fail(string message)
    {
        MessageBox.Show(message, "NetConnect", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        return false;
    }

    private void BtnImport_Click(object? sender, EventArgs e)
    {
        try
        {
            var profile = SsUriParser.Parse(_txtUri.Text);
            _txtHost.Text = profile.Server;
            _txtPort.Text = profile.ServerPort.ToString();
            _txtPassword.Text = profile.Password;
            var index = _cmbMethod.Items.IndexOf(profile.Method);
            if (index < 0)
            {
                MessageBox.Show($"Метод шифрования «{profile.Method}» не поддерживается", "NetConnect",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            _cmbMethod.SelectedIndex = index;
            _config.Prefix = profile.Prefix;
            _lblStatus.Text = profile.Tag is null
                ? $"Профиль импортирован: {profile.Server}:{profile.ServerPort}"
                : $"Профиль импортирован: {profile.Tag}";
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Не удалось разобрать ссылку: {ex.Message}", "NetConnect",
                MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private async void BtnConnect_Click(object? sender, EventArgs e)
    {
        if (_connected)
        {
            await DisconnectAsync();
            return;
        }

        if (!SaveFormToConfig())
            return;

        try
        {
            var profile = new SsProfile(
                _config.Server, _config.ServerPort, _config.Password,
                _config.Method, null, _config.Prefix);

            _server = new Socks5Server(_config.LocalPort, profile);
            _server.Status += message => BeginInvoke(() => _lblStatus.Text = message);
            _server.Error += message => BeginInvoke(() => _lblStatus.Text = $"Ошибка: {message}");
            _server.Start();
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, "NetConnect", MessageBoxButtons.OK, MessageBoxIcon.Error);
            _server = null;
            return;
        }

        if (_config.SetSystemProxy)
        {
            try
            {
                SystemProxy.Enable("127.0.0.1", _config.LocalPort);
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Не удалось включить системный прокси: {ex.Message}", "NetConnect",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        _connected = true;
        _btnConnect.Text = "Отключить";
        _lblStatus.Text = $"Подключено — 127.0.0.1:{_config.LocalPort}";
        _tray.Text = $"NetConnect — подключено ({_config.Server})";
    }

    private async Task DisconnectAsync()
    {
        if (_config.SetSystemProxy)
        {
            try
            {
                SystemProxy.Disable();
            }
            catch
            {
            }
        }

        if (_server is not null)
        {
            await _server.StopAsync();
            _server = null;
        }

        _connected = false;
        _btnConnect.Text = "Подключить";
        _lblStatus.Text = "Отключено";
        _tray.Text = "NetConnect";
    }

    private async void MainForm_FormClosing(object? sender, FormClosingEventArgs e)
    {
        if (e.CloseReason == CloseReason.UserClosing && _connected)
        {
            e.Cancel = true;
            Hide();
            return;
        }

        if (_connected)
            await DisconnectAsync();
        _tray.Dispose();
    }
}
