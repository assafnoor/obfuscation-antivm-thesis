void SECRET_1(unsigned long *input , unsigned long *output ) 
{ 
  unsigned long localStaticState[4] ;
  unsigned int _induction1_0_4 ;
  unsigned int _index0_25 ;
  int OPAQUE6 ;
  int OPAQUE7 ;
  unsigned long _TIG_FN_rGP6_6_SECRET_1_next ;

  {
  {
  _TIG_FN_rGP6_6_SECRET_1_next = 12UL;
  }
  while (1) {
    switch (_TIG_FN_rGP6_6_SECRET_1_next) {
    case 4UL: ;
    if (OPAQUE6) {
      {
      _TIG_FN_rGP6_6_SECRET_1_next = 7UL;
      }
    } else {
      {
      _TIG_FN_rGP6_6_SECRET_1_next = 5UL;
      }
    }
    break;
    case 14UL: ;
    return;
    break;
    case 12UL: 
    OPAQUE6 = (int )((((((((((((((((((((((((((((unsigned int )(! (_TIG_iO_rGP6_2_main_opaque_array_1[((unsigned int )(((_TIG_iE_rGP6_1_entropy - 6) ^  /* … опущено 11 223 симв. … */ GP6_2_main_opaque_array_1[2]) << 11U)));
    {
    _TIG_FN_rGP6_6_SECRET_1_next = 4UL;
    }
    break;
    case 1UL: 
    _induction1_0_4 = (unsigned int )(((unsigned long )_induction1_0_4 + 1UL) % 4UL);
    _index0_25 = (unsigned int )((unsigned long )_index0_25 + 2UL);
    {
    _TIG_FN_rGP6_6_SECRET_1_next = 10UL;
    }
    break;
    case 3UL: 
    *(output + 0UL) = (localStaticState[0UL] + localStaticState[1UL]) ^ localStaticState[2UL] * localStaticState[3UL];
    {
    _TIG_FN_rGP6_6_SECRET_1_next = 14UL;
    }
    break;
    case 13UL: ;
    {
    _TIG_FN_rGP6_6_SECRET_1_next = 10UL;
    }
    break;
    case 6UL: ;
    if (OPAQUE7) {
      {
      _TIG_FN_rGP6_6_SECRET_1_next = 13UL;
      }
    } else {
      {
      _TIG_FN_rGP6_6_SECRET_1_next = 2UL;
      }
    }
    break;
    case 5UL: 
    OPAQUE7 = (int )(((((((((((((((((((((((((((((_TIG_iO_rGP6_2_main_opaque_array_1[((unsigned int )(((_TIG_iE_rGP6_1_entropy - 2) + ((long )(_TIG_iE_ /* … опущено 22 244 симв. … */ )) ^ 4372284098815350910UL)) << 15U))));
    {
    _TIG_FN_rGP6_6_SECRET_1_next = 6UL;
    }
    break;
    case 10UL: ;
    if ((unsigned long )_index0_25 < 26UL) {
      {
      _TIG_FN_rGP6_6_SECRET_1_next = 1UL;
      }
    } else {
      {
      _TIG_FN_rGP6_6_SECRET_1_next = 3UL;
      }
    }
    break;
    case 7UL: ;
    {
    _TIG_FN_rGP6_6_SECRET_1_next = 10UL;
    }
    break;
    case 2UL: 
    localStaticState[0UL] = *(input + 0UL) + 790015903UL;
    localStaticState[1UL] = *(input + 0UL) - 416007498UL;
    localStaticState[2UL] = *(input + 0UL) + localStaticState[0UL];
    localStaticState[3UL] = (*(input + 0UL) ^ 287693057UL) | 1626585122UL;
    _induction1_0_4 = 0U;
    _index0_25 = 0U;
    {
    _TIG_FN_rGP6_6_SECRET_1_next = 10UL;
    }
    break;
    default: 
    break;
    }
  }
}
}
