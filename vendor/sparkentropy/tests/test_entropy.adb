--  Smoke test: the generator initialises and produces output on this
--  machine, and the health tests classify failures into the two SP
--  800-90B tiers at jitterentropy's cutoffs (fed directly, since a live
--  source does not trip them on demand).
with Ada.Text_IO;    use Ada.Text_IO;
with Ada.Command_Line;
with Interfaces;     use Interfaces;
with SPARKEntropy;   use SPARKEntropy;
with SPARKEntropy.Health;
with SPARKEntropy.Noise;
with Keccak.Types;
with SHAKE;

procedure Test_Entropy is
   State : Entropy_State;
   OK    : Boolean;
   Buf   : Byte_Seq (0 .. 31);
   Fail  : Natural := 0;

   procedure Check (Name : String; Cond : Boolean) is
   begin
      if Cond then
         Put_Line ("  PASS: " & Name);
      else
         Put_Line ("  FAIL: " & Name);
         Fail := Fail + 1;
      end if;
   end Check;

   --  Drive one test with N identical observations; report the status
   --  after the last one.
   function RCT_After (S : in out Entropy_State; N : Positive) return Health_Status is
      St : Health_Status := Healthy;
   begin
      for I in 1 .. N loop
         Health.Update_RCT (S, True, St);
      end loop;
      return St;
   end RCT_After;

   function APT_After (S : in out Entropy_State; N : Positive) return Health_Status is
      St : Health_Status := Healthy;
   begin
      for I in 1 .. N loop
         Health.Update_APT (S, 12345, St);
      end loop;
      return St;
   end APT_After;

   function Lag_After (S : in out Entropy_State; N : Positive) return Health_Status is
      St : Health_Status := Healthy;
   begin
      for I in 1 .. N loop
         Health.Update_Lag (S, 777, St);
      end loop;
      return St;
   end Lag_After;

   procedure Health_Tiers is
      S  : Entropy_State;   --  default OSR = Min_OSR = 3
      St : Health_Status;
   begin
      Put_Line ("Health tiers at OSR 3 (jitterentropy cutoffs)");
      --  RCT: 30 * OSR = 90 intermittent, 60 * OSR = 180 permanent
      Health.Reset_Health (S);
      Check ("RCT: 89 stuck -> Healthy", RCT_After (S, 89) = Healthy);
      Health.Update_RCT (S, True, St);
      Check ("RCT: 90th stuck -> Intermittent", St = Intermittent);
      Check ("RCT: 179th stuck -> still Intermittent", RCT_After (S, 89) = Intermittent);
      Health.Update_RCT (S, True, St);
      Check ("RCT: 180th stuck -> Permanent", St = Permanent);
      Health.Update_RCT (S, False, St);
      Check ("RCT: a non-stuck delta clears the count", St = Healthy);

      --  APT: base counts as one; cutoffs 459 intermittent, 479 permanent
      Health.Reset_Health (S);
      Check ("APT: 458 repeats of the base -> Healthy", APT_After (S, 458) = Healthy);
      Health.Update_APT (S, 12345, St);
      Check ("APT: 459th -> Intermittent", St = Intermittent);
      Check ("APT: 478th -> still Intermittent", APT_After (S, 19) = Intermittent);
      Health.Update_APT (S, 12345, St);
      Check ("APT: 479th -> Permanent", St = Permanent);
      Health.Reset_Health (S);
      Health.Update_APT (S, 1, St);
      Health.Update_APT (S, 2, St);
      Check ("APT: a different delta is not counted", St = Healthy);

      --  Lag predictor: local cutoffs 111 intermittent, 177 permanent on
      --  a constant delta (every predictor is right every time)
      Health.Reset_Health (S);
      Check ("Lag: 8 fill + 110 hits -> Healthy", Lag_After (S, 8 + 110) = Healthy);
      Health.Update_Lag (S, 777, St);
      Check ("Lag: 111th hit -> Intermittent", St = Intermittent);
      Check ("Lag: 176th hit -> still Intermittent", Lag_After (S, 65) = Intermittent);
      Health.Update_Lag (S, 777, St);
      Check ("Lag: 177th hit -> Permanent", St = Permanent);
      Health.Reset_Health (S);
      for I in 1 .. 200 loop
         Health.Update_Lag (S, U64 (I) * 7919, St);
      end loop;
      Check ("Lag: distinct deltas never predicted", St = Healthy);

      --  ENT-H1: 0-entropy periodic sequences (period 3 and period 5,
      --  coprime to Lag_History = 8) MUST be caught by relative-lag
      --  predictors (lag 3 / lag 5) and trigger Permanent failure.
      declare
         Saw_Interm : Boolean := False;
         Saw_Perm   : Boolean := False;
         Pat3       : constant array (0 .. 2) of U64 := (100, 200, 300);
         Pat5       : constant array (0 .. 4) of U64 := (11, 22, 33, 44, 55);
      begin
         Health.Reset_Health (S);
         for I in 0 .. 8 + 200 loop
            Health.Update_Lag (S, Pat3 (I mod 3), St);
            if St = Intermittent then Saw_Interm := True; end if;
            if St = Permanent then Saw_Perm := True; end if;
         end loop;
         Check ("ENT-H1: Lag detects period-3 deterministic sequence (Intermittent + Permanent)",
                Saw_Interm and then Saw_Perm);

         Saw_Interm := False;
         Saw_Perm   := False;
         Health.Reset_Health (S);
         for I in 0 .. 8 + 200 loop
            Health.Update_Lag (S, Pat5 (I mod 5), St);
            if St = Intermittent then Saw_Interm := True; end if;
            if St = Permanent then Saw_Perm := True; end if;
         end loop;
         Check ("ENT-H1: Lag detects period-5 deterministic sequence (Intermittent + Permanent)",
                Saw_Interm and then Saw_Perm);
      end;

      --  Combined verdict is the worst of the three
      Health.Reset_Health (S);
      for I in 1 .. 179 loop
         Health.Check_Health (S, U64 (I), True, St);
      end loop;
      Check ("Check_Health: RCT intermittent dominates a healthy APT/lag", St = Intermittent);
      Health.Check_Health (S, 180, True, St);
      Check ("Check_Health: permanent dominates", St = Permanent);
   end Health_Tiers;

begin
   Put_Line ("SPARKEntropy Test");
   Put_Line ("=================");

   Health_Tiers;

   Put ("Initializing (1024 samples)... ");
   Init (State, OK);
   if not OK then
      Put_Line ("FAILED - timer unsuitable or start-up health failure");
      Ada.Command_Line.Set_Exit_Status (1);
      return;
   end if;
   Put_Line ("OK (OSR" & Current_OSR (State)'Image & ", health "
             & Last_Health (State)'Image & ")");

   for Round in 1 .. 5 loop
      Put ("Generate 32 bytes #" & Round'Image & ": ");
      Generate (State, Buf, OK);
      if not OK then
         Put_Line ("FAILED - permanent health failure");
         Ada.Command_Line.Set_Exit_Status (1);
         return;
      end if;
      for I in Buf'Range loop
         declare
            V : constant Unsigned_8 := Unsigned_8 (Buf (I));
            Hi : constant Natural := Natural (Shift_Right (V, 4));
            Lo : constant Natural := Natural (V and 16#0F#);
            Hex : constant String := "0123456789abcdef";
         begin
            Put (Hex (Hi + 1) & Hex (Lo + 1));
         end;
      end loop;
      New_Line;
   end loop;
   Check ("Generate: no intermittent reset in 5 blocks", Intermittent_Resets (State) = 0);
   Check ("Generate: health Healthy", Last_Health (State) = Healthy);

   --  ENT-H2: Re-Init on a state with stale Timer_GCD / Prev_Delta* MUST reset
   --  Timer_GCD before Measure_Jitter so re-Init succeeds and computes a fresh GCD.
   declare
      Re_State : Entropy_State;
      Re_OK    : Boolean;
   begin
      Re_State.Timer_GCD := 1_000_000_000;
      Re_State.Prev_Time := 123_456_789;
      Re_State.Prev_Delta := 999_999;
      Re_State.Prev_Delta2 := 999_999;
      Init (Re_State, Re_OK);
      Check ("ENT-H2: Init resets stale Timer_GCD/Prev_Delta* and succeeds",
             Re_OK and then Re_State.Timer_GCD < 1_000_000_000);
   end;

   --  ENT-M1: Compute_Delta handles 64-bit wraparound and rejects backward jumps
   Check ("ENT-M1: Compute_Delta normal delta",
          Noise.Compute_Delta (100, 150) = 50);
   Check ("ENT-M1: Compute_Delta 64-bit wraparound",
          Noise.Compute_Delta (U64'Last - 9, 5) = 15);
   Check ("ENT-M1: Compute_Delta backward jump -> 0 (stuck)",
          Noise.Compute_Delta (1000, 900) = 0);

   --  ENT-M1: State.Mem carries non-zero bytes after Generate
   declare
      Any_NZ : Boolean := False;
   begin
      for B of State.Mem loop
         if B /= 0 then
            Any_NZ := True;
            exit;
         end if;
      end loop;
      Check ("ENT-M1: Memory_Walk populates non-zero State.Mem", Any_NZ);
   end;

   --  ENT-R6-M1: Forward secrecy / backtracking resistance: squeezing a copy
   --  of State.Pool right after Generate MUST NOT reproduce the last output!
   declare
      Pool_Copy : SHAKE.SHAKE256.Context := State.Pool;
      Replayed  : Keccak.Types.Byte_Array (1 .. 32);
      Matches   : Boolean := True;
   begin
      SHAKE.SHAKE256.Extract (Pool_Copy, Replayed);
      for I in 0 .. 31 loop
         if Byte (Replayed (I + 1)) /= Buf (I) then
            Matches := False;
            exit;
         end if;
      end loop;
      Check ("ENT-R6-M1: Generate ratchets State.Pool (no backtracking replay)",
             not Matches);
   end;

   --  ENT-M2: Sanitize zeroes Mem, Jitter_State, Xo, Timer_GCD, Initialized
   Sanitize (State);
   declare
      All_Z : Boolean := not State.Initialized and then State.Timer_GCD = 0
                         and then State.Xo.S0 = 0 and then State.Xo.S1 = 0
                         and then State.Xo.S2 = 0 and then State.Xo.S3 = 0;
   begin
      for B of State.Mem loop
         if B /= 0 then All_Z := False; exit; end if;
      end loop;
      for W of State.Jitter_State loop
         if W /= 0 then All_Z := False; exit; end if;
      end loop;
      Check ("ENT-M2: Sanitize zeroes all entropy state", All_Z);
   end;

   if Fail > 0 then
      Put_Line ("FAIL:" & Fail'Image & " checks");
      Ada.Command_Line.Set_Exit_Status (1);
   else
      Put_Line ("PASS");
   end if;
end Test_Entropy;
