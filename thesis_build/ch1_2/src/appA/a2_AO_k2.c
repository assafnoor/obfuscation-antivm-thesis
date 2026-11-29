void SECRET_1(unsigned long *input , unsigned long *output ) 
{ 
  unsigned long localStaticState[4] ;
  unsigned int _induction1_0_4 ;
  unsigned int _index0_25 ;
  int OPAQUE6 ;
  int OPAQUE7 ;

  {
  {
  OPAQUE6 = (int )((((((((((((((((((((((((((((unsigned int )(! (_TIG_iO_5PBW_2_main_opaque_array_1[((unsigned int )(((_TIG_iE_5PBW_1_entropy - 6) ^ (( /* … опущено 11 221 симв. … */ PBW_2_main_opaque_array_1[2]) << 11U)));
  if (OPAQUE6) {

  } else {
    {
    OPAQUE7 = (int )(((((((((((((((((((((((((((((_TIG_iO_5PBW_2_main_opaque_array_1[((unsigned int )(((_TIG_iE_5PBW_1_entropy - 2) + ((long )(_TIG_iE_ /* … опущено 22 244 симв. … */ )) ^ 4372284098815350910UL)) << 15U))));
    if (OPAQUE7) {

    } else {
      localStaticState[0UL] = *(input + 0UL) + 790015903UL;
      localStaticState[1UL] = *(input + 0UL) - 416007498UL;
      localStaticState[2UL] = *(input + 0UL) + localStaticState[0UL];
      localStaticState[3UL] = (*(input + 0UL) ^ 287693057UL) | 1626585122UL;
      _induction1_0_4 = 0U;
      _index0_25 = 0U;
    }
    }
  }
  }
  while ((unsigned long )_index0_25 < 26UL) {
    _induction1_0_4 = (unsigned int )(((unsigned long )_induction1_0_4 + 1UL) % 4UL);
    _index0_25 = (unsigned int )((unsigned long )_index0_25 + 2UL);
  }
  *(output + 0UL) = (localStaticState[0UL] + localStaticState[1UL]) ^ localStaticState[2UL] * localStaticState[3UL];
  return;
}
}
