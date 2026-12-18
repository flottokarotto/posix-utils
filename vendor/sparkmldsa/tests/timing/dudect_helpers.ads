package Dudect_Helpers is
   procedure Time_Test
     (Name      : String;
      Prepare   : not null access procedure (Second : Boolean);
      Subject   : not null access procedure;
      N         : Positive := 2_000;
      Threshold : Float := 4.5);
end Dudect_Helpers;
