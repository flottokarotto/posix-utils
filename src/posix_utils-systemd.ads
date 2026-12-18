--  SPDX-License-Identifier: 0BSD

with Posix_Utils.Process;

--  Decoupled wrappers for systemd (systemctl, hostnamectl, timedatectl)
--  executed via fork/execvp without shell invocation.
package Posix_Utils.SystemD is

   SystemD_Error    : exception;
   Invalid_Timezone : exception;

   procedure Start_Unit   (Unit : String; Use_Sudo : Boolean := not Process.Is_Root);
   procedure Stop_Unit    (Unit : String; Use_Sudo : Boolean := not Process.Is_Root);
   procedure Restart_Unit (Unit : String; Use_Sudo : Boolean := not Process.Is_Root);
   procedure Reload_Unit  (Unit : String; Use_Sudo : Boolean := not Process.Is_Root);
   procedure Enable_Unit  (Unit : String; Use_Sudo : Boolean := not Process.Is_Root);
   procedure Disable_Unit (Unit : String; Use_Sudo : Boolean := not Process.Is_Root);

   function Is_Unit_Active (Unit : String) return Boolean;

   procedure Set_Hostname (Hostname : String; Use_Sudo : Boolean := not Process.Is_Root);
   procedure Set_Timezone (Timezone : String; Use_Sudo : Boolean := not Process.Is_Root);
   procedure Set_NTP      (Enabled  : Boolean; Use_Sudo : Boolean := not Process.Is_Root);
   procedure Set_Time     (Timestamp : String; Use_Sudo : Boolean := not Process.Is_Root);

end Posix_Utils.SystemD;
