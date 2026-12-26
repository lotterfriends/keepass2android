// This file is part of Keepass2Android, Copyright 2025 Philipp Crocoll.
//
//   Keepass2Android is free software: you can redistribute it and/or modify
//   it under the terms of the GNU General Public License as published by
//   the Free Software Foundation, either version 3 of the License, or
//   (at your option) any later version.
//
//   Keepass2Android is distributed in the hope that it will be useful,
//   but WITHOUT ANY WARRANTY; without even the implied warranty of
//   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//   GNU General Public License for more details.
//
//   You should have received a copy of the GNU General Public License
//   along with Keepass2Android.  If not, see <http://www.gnu.org/licenses/>.


#if !NoNet
using System;
using System.Collections.Generic;
using System.Linq;
using Android.App;
using Android.Gms.Common;
using Android.OS;
using Android.Views;
using Android.Widget;
using AnTaSync.Client;
using Google.Android.Material.Dialog;
using keepass2android.Io;
using keepass2android.Utils;
#if !NO_QR_SCANNER
using Xamarin.Google.MLKit.Vision.Barcode.Common;
using Xamarin.Google.MLKit.Vision.CodeScanner;
#endif

namespace keepass2android
{
  /// <summary>
  /// Lets the user select an AnTaSync vault this app is already paired with, or pair with a new one.
  /// </summary>
  public class AnTaSyncPairingDialog
  {
    private readonly Activity _activity;
    private readonly Util.FileSelectedHandler _onStartBrowse;
    private readonly Action _onCancel;
    private readonly AnTaSyncAccountStore _accounts;

    public AnTaSyncPairingDialog(Activity activity, Util.FileSelectedHandler onStartBrowse, Action onCancel)
    {
      _activity = activity;
      _onStartBrowse = onStartBrowse;
      _onCancel = onCancel;
      _accounts = new AnTaSyncAccountStore(activity);
    }

    public void Show()
    {
      var accountIds = _accounts.AccountIds;
      if (accountIds.Count == 0)
      {
        ShowPairing();
        return;
      }

      var items = accountIds.Select(DisplayName).Append(_activity.GetString(Resource.String.antasync_add_vault)).ToArray();
      new MaterialAlertDialogBuilder(_activity)
        .SetTitle(Resource.String.antasync_select_title)
        .SetItems(items, (sender, args) =>
        {
          if (args.Which < accountIds.Count)
            Open(accountIds[args.Which]);
          else
            ShowPairing();
        })
        .SetNeutralButton(Resource.String.antasync_remove_vault, (sender, args) => SelectVaultToRemove(accountIds))
        .SetNegativeButton(Android.Resource.String.Cancel, (sender, args) => _onCancel())
        .SetCancelable(false)
        .Show();
    }

    private static string DisplayName(string accountId) =>
      new AnTaSyncPath(accountId, "").ToDisplayString().Substring(AnTaSyncPath.Prefix.Length);

    private void SelectVaultToRemove(IReadOnlyList<string> accountIds)
    {
      if (accountIds.Count == 1)
      {
        ConfirmRemoval(accountIds[0]);
        return;
      }
      new MaterialAlertDialogBuilder(_activity)
        .SetTitle(Resource.String.antasync_remove_vault)
        .SetItems(accountIds.Select(DisplayName).ToArray(), (sender, args) => ConfirmRemoval(accountIds[args.Which]))
        .SetNegativeButton(Android.Resource.String.Cancel, (sender, args) => Show())
        .SetCancelable(false)
        .Show();
    }

    private void ConfirmRemoval(string accountId)
    {
      new MaterialAlertDialogBuilder(_activity)
        .SetTitle(Resource.String.antasync_remove_title)
        .SetMessage(_activity.GetString(Resource.String.antasync_remove_confirm, DisplayName(accountId)))
        .SetPositiveButton(Resource.String.remove_from_filelist, (sender, args) => Remove(accountId))
        .SetNegativeButton(Android.Resource.String.Cancel, (sender, args) => Show())
        .SetCancelable(false)
        .Show();
    }

    private void Remove(string accountId)
    {
      new SimpleLoadingDialog(_activity, _activity.GetString(Resource.String.antasync_removing), false, () =>
      {
        bool signedOff = false;
        try
        {
          var account = _accounts.Get(accountId);
          using var timeout = new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(15));
          signedOff = System.Threading.Tasks.Task.Run(() => AnTaSyncVault.UnpairAsync(account, timeout.Token)).GetAwaiter().GetResult();
        }
        catch (Exception e)
        {
          //e.g. offline, or the credentials can't be read anymore. That must not keep them on this device.
          Kp2aLog.Log("Could not sign off from AnTaSync: " + e);
        }

        try
        {
          _accounts.Remove(accountId);
        }
        catch (Exception e)
        {
          Kp2aLog.LogUnexpectedError(e);
          return () => ShowError(Util.GetErrorMessage(e), Show);
        }
        if (signedOff)
          return AfterRemoval;
        return () => ShowError(_activity.GetString(Resource.String.antasync_removed_only_here), AfterRemoval);
      }).Execute();
    }

    private void AfterRemoval()
    {
      if (_accounts.AccountIds.Count > 0)
        Show();
      else
        _onCancel();
    }

    private void Open(string accountId)
    {
      if (!_accounts.GetState(accountId).RolledBack)
      {
        Browse(accountId);
        return;
      }
      new MaterialAlertDialogBuilder(_activity)
        .SetTitle(Resource.String.antasync_rolled_back_title)
        .SetMessage(Resource.String.antasync_rolled_back)
        .SetPositiveButton(Resource.String.antasync_accept_state, (sender, args) =>
        {
          _accounts.AcceptServerState(accountId);
          Browse(accountId);
        })
        .SetNegativeButton(Android.Resource.String.Cancel, (sender, args) => _onCancel())
        .SetCancelable(false)
        .Show();
    }

    private void Browse(string accountId) => _onStartBrowse(new AnTaSyncPath(accountId, "").ToString());

    private void ShowPairing()
    {
      View view = _activity.LayoutInflater.Inflate(Resource.Layout.antasync_pairing, null);
      var codeView = view.FindViewById<EditText>(Resource.Id.antasync_code);
      var deviceNameView = view.FindViewById<EditText>(Resource.Id.antasync_device_name);
      deviceNameView.Text = Build.Model + " (KP2A)";
      SetUpScanButton(view.FindViewById<Button>(Resource.Id.antasync_scan), codeView);

      var dialog = new MaterialAlertDialogBuilder(_activity)
        .SetTitle(Resource.String.antasync_pair_title)
        .SetView(view)
        .SetPositiveButton(Resource.String.antasync_pair, (sender, args) => { })
        .SetNegativeButton(Android.Resource.String.Cancel, (sender, args) => _onCancel())
        .SetCancelable(false)
        .Create();
      dialog.Show();

      //set after Show(), so that the dialog stays open when something is wrong
      dialog.GetButton((int)Android.Content.DialogButtonType.Positive).Click += (sender, args) =>
      {
        AnTaSyncPairingCode code;
        try
        {
          code = AnTaSyncPairingCode.Parse(codeView.Text ?? "");
        }
        catch (FormatException)
        {
          ShowError(_activity.GetString(Resource.String.antasync_invalid_code));
          return;
        }

        string deviceName = string.IsNullOrWhiteSpace(deviceNameView.Text) ? Build.Model : deviceNameView.Text.Trim();
        if (!code.IsInsecure)
        {
          Pair(dialog, code, deviceName);
          return;
        }
        new MaterialAlertDialogBuilder(_activity)
          .SetMessage(_activity.GetString(Resource.String.antasync_insecure_warning, code.Server.Authority))
          .SetPositiveButton(Resource.String.Continue, (o, e) => Pair(dialog, code, deviceName))
          .SetNegativeButton(Android.Resource.String.Cancel, (o, e) => { })
          .Show();
      };
    }

    private void Pair(Dialog dialog, AnTaSyncPairingCode code, string deviceName)
    {
      new SimpleLoadingDialog(_activity, _activity.GetString(Resource.String.antasync_pairing), false, () =>
      {
        try
        {
          var account = System.Threading.Tasks.Task.Run(() => AnTaSyncVault.PairAsync(code, deviceName)).GetAwaiter().GetResult();
          _accounts.Save(account);
          return () =>
          {
            dialog.Dismiss();
            Open(account.Id);
          };
        }
        catch (Exception e)
        {
          Kp2aLog.LogUnexpectedError(e);
          return () => ShowError(Util.GetErrorMessage(e));
        }
      }).Execute();
    }

    /// <summary>App.ShowMessage would show the message behind the pairing dialog.</summary>
    private void ShowError(string message, Action onClose = null)
    {
      new MaterialAlertDialogBuilder(_activity)
        .SetMessage(message)
        .SetPositiveButton(Android.Resource.String.Ok, (sender, args) => onClose?.Invoke())
        .SetCancelable(onClose == null)
        .Show();
    }

    private void SetUpScanButton(Button button, EditText codeView)
    {
#if !NO_QR_SCANNER
      if (GoogleApiAvailability.Instance.IsGooglePlayServicesAvailable(_activity) == ConnectionResult.Success)
      {
        button.Click += (sender, args) =>
        {
          var options = new GmsBarcodeScannerOptions.Builder().SetBarcodeFormats(Barcode.FormatQrCode).Build();
          GmsBarcodeScanning.GetClient(_activity, options).StartScan()
            .AddOnSuccessListener(new SuccessListener(barcode => codeView.Text = barcode.RawValue))
            .AddOnFailureListener(new FailureListener(e => ShowError(Util.GetErrorMessage(e))));
        };
        return;
      }
#endif
      button.Visibility = ViewStates.Gone;
    }
  }
}
#endif
